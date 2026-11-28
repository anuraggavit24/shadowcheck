"""
ShadowCheck detector - per-vehicle consistency checks.

Pure logic, no I/O: feed it telemetry dicts with Detector.process(msg, now) and it
returns the events to publish. Every GPS fix is checked against the vehicle's
"physical shadow" - signals a GNSS spoofer does not control:

  odometer + IMU yaw  -> dead-reckoned track      (slow drift, regional spoof)
  odometer            -> distance between fixes    (position jumps)
  CAN wheel speed     -> GPS speed                 (speed mismatch)
  serving cell tower  -> plausible position area   (jumps / long drifts)
  GNSS signal stats   -> spoofer signature         (strong, flat C/N0)
  server clock        -> message timestamp         (time spoofing)
  tyre pressures      -> thermal model             (leaks / punctures)

Labels: suspected_attack, sensor_fault, data_quality.
Fleet-level correlation (single vs regional) is done downstream by the correlator.
"""

import csv
import math
import uuid
from collections import OrderedDict, deque

EARTH_R = 6371000.0

# evidence weights: confidence = 1 - prod(1 - w * strength)
WEIGHTS = {
    "position_jump": 0.60,
    "tower_mismatch": 0.60,
    "clock_anomaly": 0.60,
    "gnss_anomaly": 0.45,
    "dr_residual": 0.45,
    "speed_mismatch": 0.35,
    "gps_dropout": 0.70,
    "gps_frozen": 0.70,
    "tyre_pressure_loss": 0.70,
}
# signals a GNSS spoofer produces but a broken receiver does not
SPOOF_SIGNATURE = {"position_jump", "gnss_anomaly", "clock_anomaly"}
# GPS disagrees with the physical shadow - spoofing OR receiver fault
KINEMATIC = {"dr_residual", "speed_mismatch", "tower_mismatch"}
FAULT_ONLY = {"gps_dropout", "gps_frozen", "tyre_pressure_loss"}
HEADING_GAIN = 0.01        # per second: how fast GPS heading corrects the IMU heading when clean
SUSPICION_HOLD_S = 60      # freeze heading correction this long after any suspicious signal

DR_WINDOW_S = 120          # dead-reckoning window
DR_MIN_SPAN_S = 60         # need at least this much history to evaluate
WARMUP_S = 60              # history needed before full confidence
CLEAR_AFTER_S = 20         # label clears after this long without evidence
REEMIT_EVERY_S = 15        # active alerts are re-published at most this often
DEDUP_CAPACITY = 100_000


# ---------------------------------------------------------------- geo

def haversine(lat1, lon1, lat2, lon2):
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * EARTH_R * math.asin(math.sqrt(min(1.0, a)))


def project(lat, lon, bearing_deg, dist_m):
    """Move dist_m metres from (lat, lon) along bearing_deg (flat-earth, fine for <10 km)."""
    b = math.radians(bearing_deg)
    dlat = dist_m * math.cos(b) / EARTH_R
    dlon = dist_m * math.sin(b) / (EARTH_R * math.cos(math.radians(lat)))
    return lat + math.degrees(dlat), lon + math.degrees(dlon)


def load_towers(path):
    towers = {}
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            towers[row["tower_id"]] = (float(row["lat"]), float(row["lon"]), float(row["range_m"]))
    return towers


# ---------------------------------------------------------------- validation

def _num(x, lo=None, hi=None):
    if isinstance(x, bool) or not isinstance(x, (int, float)) or not math.isfinite(x):
        return False
    if lo is not None and x < lo:
        return False
    if hi is not None and x > hi:
        return False
    return True


def validate(msg):
    """Return a list of data-quality problems ([] = usable)."""
    p = []
    ts = msg.get("ts")
    if not (isinstance(ts, int) and not isinstance(ts, bool)):
        p.append("ts_missing_or_not_int")
    gps = msg.get("gps")
    if not isinstance(gps, dict):
        p.append("gps_missing")
    elif gps.get("fix") is True:
        if not _num(gps.get("lat"), -90, 90) or not _num(gps.get("lon"), -180, 180):
            p.append("gps_position_invalid")
        if not _num(gps.get("speed_kmh"), 0, 400):
            p.append("gps_speed_invalid")
        if not _num(gps.get("heading_deg"), 0, 360):
            p.append("gps_heading_invalid")
    can = msg.get("can")
    if not isinstance(can, dict):
        p.append("can_missing")
    else:
        if not _num(can.get("wheel_speed_kmh"), 0, 400):
            p.append("wheel_speed_invalid")
        if not _num(can.get("odometer_km"), 0):
            p.append("odometer_invalid")
        if not _num(can.get("rpm"), 0, 20000):
            p.append("rpm_invalid")
    imu = msg.get("imu")
    if not isinstance(imu, dict) or not _num(imu.get("yaw_rate_dps"), -720, 720):
        p.append("imu_missing_or_invalid")
    tyres = msg.get("tyres_psi")
    if not (isinstance(tyres, list) and len(tyres) == 4 and all(_num(t, 5, 80) for t in tyres)):
        p.append("tyres_invalid")
    # a missing cell block is NOT a data-quality alert: it only lowers confidence
    return p


# ---------------------------------------------------------------- state

class VehicleState:
    def __init__(self, vid, now):
        self.vid = vid
        self.route_id = None
        self.first_seen = now
        self.last_now = None
        self.hist = deque()               # (now, lat, lon, odo_m, psi_after_deg, dpsi_deg)
        self.psi = None                   # trusted heading: IMU-integrated, GPS-corrected when clean
        self.suspicious_until = 0.0
        self.recover_until = 0.0          # after a receiver fault, the snap-back is not a jump
        self.psi_resync = False           # re-anchor trusted heading from GPS after a data gap
        self.fixes_since_gap = 0          # GPS heading is only fresh after a few consecutive fixes
        self.dt = 1.0
        self.last_dpsi = 0.0
        self.last_ts_adv = None
        self.fix_hist = deque(maxlen=10)  # (lat, lon, odo_m) for frozen-receiver check
        self.prev_fix = None              # (now, lat, lon, odo_m)
        self.speed_flags = deque(maxlen=8)
        self.dr_flags = deque(maxlen=3)
        self.cn0 = deque(maxlen=15)
        self.sats = deque(maxlen=15)
        self.clock_base = None
        self.clock_flags = deque(maxlen=5)
        self.last_ts = None
        self.no_fix = 0
        self.heat = 0.0
        self.tyre_cold = None
        self.tyre_prev = None
        self.tyre_low = [0, 0, 0, 0]
        self.jump_until = 0.0
        self.active = {}                  # label -> episode dict
        self.last_signals = {}


class Detector:
    def __init__(self, towers, log=print):
        self.towers = towers
        self.log = log
        self.vehicles = {}
        self.seen = OrderedDict()
        self.stats = {"in": 0, "telemetry": 0, "duplicates": 0, "invalid": 0,
                      "alerts": 0, "forwarded": 0, "ignored": 0}

    # -- public -------------------------------------------------------------
    def process(self, msg, now):
        self.stats["in"] += 1
        if not isinstance(msg, dict):
            self.stats["ignored"] += 1
            return []
        mtype = msg.get("type")
        if mtype == "challenge_response":           # correlator's business
            self.stats["forwarded"] += 1
            return [msg]
        if mtype != "telemetry":
            self.stats["ignored"] += 1
            return []
        vid = msg.get("vehicle_id")
        if not isinstance(vid, str) or not vid:
            self.stats["ignored"] += 1
            return []
        self.stats["telemetry"] += 1

        st = self.vehicles.get(vid)
        if st is None:
            st = self.vehicles[vid] = VehicleState(vid, now)
            self.log(f"[detector] cold start for {vid}: warm-up {WARMUP_S}s, reduced confidence")
        if isinstance(msg.get("route_id"), str):
            st.route_id = msg["route_id"]

        out = []
        mid = msg.get("msg_id")
        if mid is not None:
            if mid in self.seen:
                self.stats["duplicates"] += 1
                out += self._decide(st, now, {"duplicate_msg_id": 1.0}, dq=True, msg=msg)
                return out
            self.seen[mid] = None
            if len(self.seen) > DEDUP_CAPACITY:
                self.seen.popitem(last=False)

        self._advance(st, msg, now)                   # time step + IMU heading, even for bad messages
        problems = validate(msg)
        if problems:
            st.psi_resync = True
            st.fixes_since_gap = 0
            self.stats["invalid"] += 1
            st.hist.clear()                           # gap in usable data: restart dead reckoning
            st.dr_flags.clear()
            st.prev_fix = None
            out += self._decide(st, now, {p: 1.0 for p in problems}, dq=True, msg=msg)
            return out

        signals = self._check(st, msg, now)
        out += self._decide(st, now, signals, dq=False, msg=msg)
        out.append(self._vehicle_state(st, msg, now, signals))
        return out

    # -- checks -------------------------------------------------------------
    def _check(self, st, msg, now):
        sig = {}
        gps, can = msg["gps"], msg["can"]
        wheel_kmh = float(can["wheel_speed_kmh"])
        odo_m = float(can["odometer_km"]) * 1000.0
        dt = st.dt
        warm = (now - st.first_seen) >= WARMUP_S

        # tyre thermal model runs on wheel speed (truthful), independent of GPS
        target = 0.12 * (wheel_kmh / 120.0) ** 2
        st.heat += (target - st.heat) * dt / 600.0
        self._check_tyres(st, msg["tyres_psi"], sig)

        # clock: message timestamp vs server receive time
        self._check_clock(st, msg["ts"], now, warm, sig)

        dpsi = st.last_dpsi
        if not gps.get("fix"):
            st.fixes_since_gap = 0
            st.no_fix += 1
            st.recover_until = now + 15
            st.psi_resync = True
            st.prev_fix = None
            st.hist.clear()
            st.dr_flags.clear()
            if st.no_fix >= 3:
                sig["gps_dropout"] = 1.0
            return sig
        st.no_fix = 0

        lat, lon = float(gps["lat"]), float(gps["lon"])
        gps_kmh = float(gps["speed_kmh"])

        # 1. position jump: distance between fixes vs odometer distance
        if st.prev_fix:
            pt, plat, plon, podo = st.prev_fix
            el = now - pt
            d = haversine(plat, plon, lat, lon)
            excess = d - max(0.0, odo_m - podo)
            if 0 < el < 5 and excess > 40:
                st.hist.clear()               # discontinuity: restart dead reckoning from here
                st.dr_flags.clear()
                st.speed_flags.clear()
                st.last_signals["dr_residual_m"] = None
                st.fix_hist.clear()
                if excess > 150 and d / el * 3.6 > wheel_kmh + 40 and now >= st.recover_until:
                    st.jump_until = now + 30
        if now < st.jump_until:
            sig["position_jump"] = 1.0
        st.prev_fix = (now, lat, lon, odo_m)

        # 2. trusted heading: IMU-integrated (above); GPS heading corrects it slowly, only while
        #    moving and nothing is suspicious (a spoofer must not be able to steer it)
        gps_heading = float(gps["heading_deg"])
        st.fixes_since_gap += 1
        moving = wheel_kmh > 10.0 and st.fixes_since_gap >= 3
        if st.psi is None or (st.psi_resync and moving and now >= st.suspicious_until):
            if moving:
                st.psi = gps_heading
                st.psi_resync = False
        else:
            if moving and now >= st.suspicious_until:
                err = ((gps_heading - st.psi + 540.0) % 360.0) - 180.0
                st.psi = (st.psi + HEADING_GAIN * dt * err) % 360.0

        # 3. frozen receiver: GPS position static while the odometer says we moved
        st.fix_hist.append((lat, lon, odo_m))
        if len(st.fix_hist) == st.fix_hist.maxlen:
            la0, lo0, od0 = st.fix_hist[0]
            spread = max(haversine(la0, lo0, la, lo) for la, lo, _ in st.fix_hist)
            if spread < 10.0 and odo_m - od0 > 60.0:
                sig["gps_frozen"] = 1.0
                st.recover_until = now + 15

        # 4. dead reckoning: odometer distance + trusted heading vs GPS track
        if st.psi is not None:
            st.hist.append((now, lat, lon, odo_m, st.psi, dpsi))
        while st.hist and now - st.hist[0][0] > DR_WINDOW_S:
            st.hist.popleft()
        res = self._dr_residual(st)
        if res is not None:
            residual, tol = res
            st.dr_flags.append(residual > tol)
            if len(st.dr_flags) == 3 and all(st.dr_flags):
                sig["dr_residual"] = min(1.0, 0.5 + (residual - tol) / max(tol, 1.0))
            sig_res = round(residual, 1)
            st.last_signals["dr_residual_m"] = sig_res

        # 5. GPS speed vs CAN wheel speed
        diff = abs(gps_kmh - wheel_kmh)
        st.speed_flags.append(diff > max(10.0, 0.2 * wheel_kmh))
        if sum(st.speed_flags) >= 5:
            sig["speed_mismatch"] = min(1.0, diff / 30.0)

        # 6. serving cell tower vs reported position
        cell = msg.get("cell") if isinstance(msg.get("cell"), dict) else {}
        tower = self.towers.get(cell.get("tower_id"))
        st.last_signals["tower_known"] = tower is not None
        if tower:
            tlat, tlon, trange = tower
            dist = haversine(lat, lon, tlat, tlon)
            limit = trange * 0.8
            st.last_signals["tower_dist_m"] = round(dist)
            if dist > limit:
                sig["tower_mismatch"] = min(1.0, 0.6 + (dist / limit - 1.0))

        # 7. GNSS signal signature: spoofers are strong and unnaturally uniform
        cn0, sats = gps.get("cn0_dbhz"), gps.get("sats")
        if _num(cn0):
            st.cn0.append(float(cn0))
        if isinstance(sats, int):
            st.sats.append(sats)
        vals = list(st.cn0)
        if len(vals) >= 8:
            last8 = vals[-8:]
            mean8 = sum(last8) / 8.0
            std8 = math.sqrt(sum((c - mean8) ** 2 for c in last8) / 8.0)
            flat_sats = len(st.sats) >= 8 and len(set(list(st.sats)[-8:])) == 1
            if mean8 > 46.5 and std8 < 0.8:
                sig["gnss_anomaly"] = 0.8 if flat_sats else 0.6
            else:
                # fast path: a sudden step up to a strong, flat signal (spoofer taking over)
                last4, prior = vals[-4:], vals[:-4]
                mean4 = sum(last4) / 4.0
                std4 = math.sqrt(sum((c - mean4) ** 2 for c in last4) / 4.0)
                if mean4 > 46.5 and std4 < 0.8 and mean4 - min(prior) > 5.0:
                    sig["gnss_anomaly"] = 0.6
        if any(k in sig for k in SPOOF_SIGNATURE | KINEMATIC):
            st.suspicious_until = now + SUSPICION_HOLD_S
        return sig

    def _advance(self, st, msg, now):
        # time step: prefer the vehicle's own timestamps (Kafka delivers in bursts, so arrival
        # gaps jitter); fall back to arrival time when the device clock looks wrong
        dt_recv = (now - st.last_now) if st.last_now is not None else 1.0
        ts = msg.get("ts")
        dt = dt_recv
        if isinstance(ts, int) and not isinstance(ts, bool):
            if st.last_ts_adv is not None:
                dt_ts = (ts - st.last_ts_adv) / 1000.0
                if 0.0 < dt_ts < 10.0 and abs(dt_ts - dt_recv) < 3.0:
                    dt = dt_ts
            st.last_ts_adv = ts
        st.dt = min(max(dt, 0.05), 10.0)
        st.last_now = now
        imu = msg.get("imu") if isinstance(msg.get("imu"), dict) else {}
        yaw = imu.get("yaw_rate_dps")
        st.last_dpsi = float(yaw) * st.dt if _num(yaw, -720, 720) else 0.0
        if not _num(yaw, -720, 720):
            st.psi_resync = True
        if st.psi is not None:
            st.psi = (st.psi + st.last_dpsi) % 360.0

    def _dr_residual(self, st):
        h = st.hist
        if len(h) < 3 or h[-1][0] - h[0][0] < DR_MIN_SPAN_S:
            return None
        _, lat, lon, odo_prev, _, _ = h[0]
        path = turn_tol = 0.0
        for (_, _, _, odo, psi_after, dpsi) in list(h)[1:]:
            step = max(0.0, odo - odo_prev)
            lat, lon = project(lat, lon, psi_after - dpsi / 2.0, step)
            path += step
            turn_tol += 0.5 * abs(math.radians(dpsi)) * step
            odo_prev = odo
        residual = haversine(lat, lon, h[-1][1], h[-1][2])
        tol = 25.0 + turn_tol + 0.025 * path
        return residual, tol

    def _check_clock(self, st, ts, now, warm, sig):
        offset = ts - now * 1000.0
        if st.clock_base is None:
            st.clock_base = offset
        dev = offset - st.clock_base
        backwards = st.last_ts is not None and ts < st.last_ts - 500
        st.last_ts = ts
        flag = (abs(dev) > 2000 or backwards) and warm
        st.clock_flags.append(flag)
        if not flag:
            alpha = 0.2 if not warm else 0.02     # adapt fast during warm-up (consumer lag settles)
            st.clock_base += alpha * (offset - st.clock_base)
        if sum(st.clock_flags) >= 3:
            sig["clock_anomaly"] = min(1.0, 0.5 + abs(dev) / 20000.0)
        st.last_signals["clock_dev_ms"] = int(dev)

    def _check_tyres(self, st, psi, sig):
        factor = 1.0 + st.heat
        if st.tyre_cold is None:
            st.tyre_cold = [p / factor for p in psi]
            st.tyre_prev = list(psi)
            return
        worst = 0.0
        for i, p in enumerate(psi):
            if p - st.tyre_prev[i] > 2.0:           # refill: new reading becomes the baseline
                st.tyre_cold[i] = p / factor
                st.tyre_low[i] = 0
            residual = p - st.tyre_cold[i] * factor
            st.tyre_low[i] = st.tyre_low[i] + 1 if residual < -2.0 else 0
            if st.tyre_low[i] >= 5:
                worst = max(worst, min(1.0, 0.5 + (-residual - 2.0) / 6.0))
        st.tyre_prev = list(psi)
        if worst:
            sig["tyre_pressure_loss"] = worst

    # -- labels & alert lifecycle ---------------------------------------------
    def _classify(self, st, signals, dq, now):
        if dq:
            return {"data_quality": (0.9, sorted(signals), "message failed validation or was a duplicate")}
        labels = {}
        attack_sig = {k: v for k, v in signals.items() if k in SPOOF_SIGNATURE or k in KINEMATIC}
        # a jump with a normal signal and a plausible tower is a receiver re-acquiring, not a spoof
        corroborated = "gnss_anomaly" in signals or "tower_mismatch" in signals
        if not corroborated:
            attack_sig.pop("position_jump", None)     # one-off re-acquisition: no label on its own
        has_signature = any(k in SPOOF_SIGNATURE for k in attack_sig)
        conf = 1.0
        for k, v in attack_sig.items():
            conf *= 1.0 - WEIGHTS[k] * v
        conf = 1.0 - conf
        damp = 1.0
        if now - st.first_seen < WARMUP_S:
            damp *= 0.7
        if not st.last_signals.get("tower_known", False):
            damp *= 0.7
        signal_known = len(st.cn0) >= 8                  # enough GNSS samples to judge the signature
        # frozen position + normal signal = stuck receiver; frozen + spoofer signal = stationary spoof
        frozen_fault = "gps_frozen" in signals and "gnss_anomaly" not in signals
        if has_signature and conf >= 0.35 and not frozen_fault:
            labels["suspected_attack"] = (round(conf * damp, 3), sorted(attack_sig),
                                          self._reason(attack_sig))
        elif attack_sig and ((not has_signature and signal_known) or frozen_fault):
            # GPS disagrees with wheels/IMU but the signal looks normal and the tower agrees:
            # receiver fault, not spoofing. Goes to maintenance.
            labels["sensor_fault"] = (round(min(0.9, conf + 0.2) * damp, 3), sorted(attack_sig),
                                      "GPS inconsistent with wheel/IMU, normal GNSS signal, tower agrees")
        faults = {k: v for k, v in signals.items() if k in FAULT_ONLY}
        if "suspected_attack" in labels:
            faults.pop("gps_frozen", None)            # explained by the spoof
        if faults:
            fc = 1.0
            for k, v in faults.items():
                fc *= 1.0 - WEIGHTS[k] * v
            prev = labels.get("sensor_fault")
            names = sorted(set(faults) | set(prev[1] if prev else []))
            labels["sensor_fault"] = (round(max(1.0 - fc, prev[0] if prev else 0.0), 3), names,
                                      self._reason(faults) if not prev else prev[2] + "; " + self._reason(faults))
        return labels

    @staticmethod
    def _reason(sig):
        text = {
            "position_jump": "position jumped further than the odometer allows",
            "tower_mismatch": "position is outside the serving cell tower's coverage",
            "clock_anomaly": "message clock jumped against server time",
            "gnss_anomaly": "GNSS signal unnaturally strong and uniform (spoofer signature)",
            "dr_residual": "GPS track drifts away from odometer+IMU dead reckoning",
            "speed_mismatch": "GPS speed disagrees with wheel speed",
            "gps_dropout": "no GPS fix",
            "gps_frozen": "GPS position frozen while the odometer advances",
            "tyre_pressure_loss": "tyre pressure below thermal-model expectation",
        }
        return "; ".join(text.get(k, k) for k in sorted(sig, key=lambda k: -sig[k]))

    def _decide(self, st, now, signals, dq, msg):
        out = []
        labels = self._classify(st, signals, dq, now)
        if "suspected_attack" in labels and "sensor_fault" in st.active and "sensor_fault" not in labels:
            ep = st.active.pop("sensor_fault")        # the attack explains the GPS disagreement
            out.append(self._alert(st, "sensor_fault", "cleared", 0.0, [],
                                   "reclassified as suspected_attack", {}, msg, now, ep))
        for label, (conf, names, reason) in labels.items():
            ep = st.active.get(label)
            if ep is None:
                ep = st.active[label] = {"alert_id": str(uuid.uuid4()), "since": now,
                                         "last_emit": 0.0, "last_seen": now, "peak": 0.0}
            ep["last_seen"] = now
            ep["peak"] = max(ep["peak"], conf)
            if now - ep["last_emit"] >= REEMIT_EVERY_S:
                ep["last_emit"] = now
                out.append(self._alert(st, label, "active", conf, names, reason, signals, msg, now, ep))
        for label in list(st.active):
            ep = st.active[label]
            if label not in labels and now - ep["last_seen"] >= CLEAR_AFTER_S:
                out.append(self._alert(st, label, "cleared", 0.0, [], "no evidence for "
                                       f"{CLEAR_AFTER_S}s", {}, msg, now, ep))
                del st.active[label]
        st.last_signals["labels"] = sorted(st.active)
        self.stats["alerts"] += len(out)
        return out

    def _alert(self, st, label, state, conf, names, reason, signals, msg, now, ep):
        gps = msg.get("gps") if isinstance(msg.get("gps"), dict) else {}
        cell = msg.get("cell") if isinstance(msg.get("cell"), dict) else {}
        return {
            "msg_id": str(uuid.uuid4()),
            "type": "alert",
            "source": "shadowcheck-detector",
            "alert_id": ep["alert_id"],
            "vehicle_id": st.vid,
            "route_id": st.route_id,
            "ts": int(now * 1000),
            "telemetry_ts": msg.get("ts") if isinstance(msg.get("ts"), int) else None,
            "label": label,
            "state": state,
            "confidence": conf,
            "peak_confidence": round(ep["peak"], 3),
            "active_since": int(ep["since"] * 1000),
            "scope": "single",
            "signals_triggered": names,
            "signals": {k: round(v, 3) for k, v in signals.items()},
            "reason": reason,
            "position": {"lat": gps.get("lat"), "lon": gps.get("lon")},
            "tower_id": cell.get("tower_id"),
            "warmup": now - st.first_seen < WARMUP_S,
        }

    def _vehicle_state(self, st, msg, now, signals):
        gps, can = msg["gps"], msg["can"]
        cell = msg.get("cell") if isinstance(msg.get("cell"), dict) else {}
        risk = 1.0
        for k, v in signals.items():
            risk *= 1.0 - WEIGHTS.get(k, 0.3) * v
        return {
            "msg_id": str(uuid.uuid4()),
            "type": "vehicle_state",
            "source": "shadowcheck-detector",
            "vehicle_id": st.vid,
            "route_id": st.route_id,
            "ts": int(now * 1000),
            "lat": gps.get("lat"),
            "lon": gps.get("lon"),
            "gps_speed_kmh": gps.get("speed_kmh"),
            "wheel_speed_kmh": can.get("wheel_speed_kmh"),
            "tower_id": cell.get("tower_id"),
            "risk": round(1.0 - risk, 3),
            "labels": sorted(st.active),
            "signals": {k: round(v, 3) for k, v in signals.items()},
            "dr_residual_m": st.last_signals.get("dr_residual_m"),
            "tower_dist_m": st.last_signals.get("tower_dist_m"),
            "clock_dev_ms": st.last_signals.get("clock_dev_ms"),
            "warmup": now - st.first_seen < WARMUP_S,
        }
