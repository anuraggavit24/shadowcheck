"""
ShadowCheck trip audit: check a car's whole journey, tower to tower.

Per car, a trip ledger records every cell handover (time, reported GPS position, odometer, fuel)
plus running totals between them (GPS track length, wheel-speed distance, tyre and rpm model
residuals) and three-tower position fixes from the modem's measurement reports.

Fleet learning (poisoning-protected): where trusted cars hand over between each pair of cells,
and the road distance between consecutive handovers. Only cars with high trust, no labels, good
health and no excluded sensors teach the map; a spot needs MIN_CARS different cars; one car can
contribute at most PER_CAR_CAP points per spot; a car later found under attack has its last
15 minutes of contributions removed.

At a random moment (hidden), when a car looks suspicious, or on request, the last segments are
audited. Each feature gives its own estimate of the same quantity, scaled by its own error:

  distance between handovers   GPS track | odometer | wheel speed x time | learned road distance | fuel
  arrival time at next cell    from learned road distance / average wheel speed
  where the handover happened  GPS position vs the fleet-learned handover spot
  three-tower position         GPS position vs trilateration from cell signal strengths
  CAN self-consistency         tyre thermal model, rpm vs speed model

Bands per feature (|z| = deviation / that feature's error): < 2 agrees, 2-4 evidence, > 4 far off.
Diagnosis from WHO disagrees with whom:
  GNSS features off, CAN + network agree   -> GPS spoofing suspected (evidence + a challenge)
  CAN features off, GNSS + network agree   -> sensor fault (or tampering if signatures failed)
  both off                                  -> telematics unit lying about several things
Every report is appended to a hash chain so audit history can't be rewritten unnoticed.

Limits: cell handovers vary with load and fading, so a learned spot has a spread of ~100-300 m
in practice (measured here, reported per spot); slow drifts below that are not visible to it.
"""

import hashlib
import json
import math
import random
import uuid
from collections import deque

from radio import rssi_to_m, trilaterate

MIN_CARS = 3                # distinct trusted cars before a learned spot is used
MIN_POINTS = 5
PER_CAR_CAP = 5
SPOT_K = 3                  # handover position: compare against the 3rd-nearest learned handover
SEGMENT_MAX_S = 1200        # audit looks back this far
AUDIT_MIN_GAP_S = 30.0
SUSPICION_GAP_S = 120.0
FUEL_L_PER_KM = 0.075
FUEL_IDLE_L_PER_H = 0.8


def haversine(lat1, lon1, lat2, lon2):
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * 6371000.0 * math.asin(math.sqrt(min(1.0, a)))


def _median(xs):
    xs = sorted(xs)
    n = len(xs)
    return None if n == 0 else (xs[n // 2] if n % 2 else 0.5 * (xs[n // 2 - 1] + xs[n // 2]))


def _band(z):
    if z is None:
        return "n/a"
    z = abs(z)
    return "agrees" if z < 2 else "evidence" if z <= 4 else "far"


BAND_RANK = {"n/a": 0, "skipped": 0, "agrees": 1, "evidence": 2, "far": 3}
GNSS = ("gps_distance", "handover_position", "trilateration")
CAN = ("odometer", "wheel_distance", "fuel", "tyres", "rpm")


class TripAuditor:
    def __init__(self, towers, random_every_s=900.0, rng=None, log=print):
        self.towers = towers
        self.random_p_per_s = 1.0 / random_every_s if random_every_s > 0 else 0.0
        self.rng = rng or random.Random()
        self.log = log
        self.spots = {}                       # (from, to) -> deque[(lat, lon, vid, t)]
        self.roads = {}                       # (key_a, key_b) -> deque[(metres, vid, t)]
        self.tri_err = deque(maxlen=500)      # trusted |GPS - trilateration| (m)
        self._spot_ref = {}                   # key -> (n points, typical K-nearest distance)
        self.chain_head = hashlib.sha256(b"shadowcheck-audit-genesis").hexdigest()
        self.stats = {"audits": 0, "learned_handovers": 0, "purged": 0, "consistent": 0,
                      "evidence": 0, "inconsistent": 0, "insufficient_data": 0}

    # ---------------------------------------------------------------- learned map
    def spot(self, key):
        pts = self.spots.get(key)
        if not pts or len(pts) < MIN_POINTS or len({p[2] for p in pts}) < MIN_CARS:
            return None
        lat = _median([p[0] for p in pts])
        lon = _median([p[1] for p in pts])
        d = [haversine(lat, lon, p[0], p[1]) for p in pts]
        sigma = max(40.0, 1.4826 * _median(d))
        return lat, lon, sigma, len(pts), len({p[2] for p in pts})

    def spot_z(self, key, lat, lon, vid):
        """How unusual is a handover at (lat, lon) for this tower pair? One tower pair can be crossed on
        several roads, so the learned points are often in clusters, and distance to their median is
        meaningless. Instead: distance to the K-th nearest point from OTHER cars, divided by the
        typical K-th-nearest distance among the learned points themselves (leave-one-out)."""
        pts = [p for p in self.spots.get(key) or () if p[2] != vid]
        if len(pts) < MIN_POINTS or len({p[2] for p in pts}) < MIN_CARS:
            return None
        k = min(SPOT_K, len(pts) - 1)
        d = sorted(haversine(lat, lon, p[0], p[1]) for p in pts)[k - 1]
        ref = self._spot_ref.get(key)
        tag = (len(self.spots[key]), self.stats["learned_handovers"] // 50)
        if ref is None or ref[0] != tag:
            allp = list(self.spots[key])
            kk = min(SPOT_K, len(allp) - 2)
            loo = [sorted(haversine(a[0], a[1], b[0], b[1]) for j, b in enumerate(allp) if j != i)[kk - 1]
                   for i, a in enumerate(allp[-120:])]
            loo.sort()
            # scale = the 95th percentile of the fleet's own K-nearest distances: an honest handover
            # lands beyond it 1 time in 20, so z = 2 at p95 lines up with the "evidence" band
            ref = self._spot_ref[key] = (tag, max(80.0, loo[int(0.95 * (len(loo) - 1))]))
        return 2.0 * d / ref[1], d, ref[1]

    def road(self, ka, kb):
        r = self.roads.get((ka, kb))
        if not r or len(r) < MIN_POINTS or len({x[1] for x in r}) < MIN_CARS:
            return None
        m = _median([x[0] for x in r])
        mad = 1.4826 * _median([abs(x[0] - m) for x in r])
        return m, max(50.0, 0.05 * m, mad)

    def _learn(self, vid, key, lat, lon, prev, odo, now):
        pts = self.spots.setdefault(key, deque(maxlen=300))
        if sum(1 for p in pts if p[2] == vid) < PER_CAR_CAP:
            pts.append((lat, lon, vid, now))
            self.stats["learned_handovers"] += 1
        if prev is not None and prev["trusted"] and now - prev["t"] < 900:
            r = self.roads.setdefault((prev["key"], key), deque(maxlen=200))
            if sum(1 for x in r if x[1] == vid) < PER_CAR_CAP:
                r.append((odo - prev["odo"], vid, now))

    def purge(self, vid, since):
        n = 0
        for store in (self.spots, self.roads):
            for k, dq in store.items():
                keep = [x for x in dq if not (x[-2] == vid and x[-1] >= since)]
                n += len(dq) - len(keep)
                dq.clear()
                dq.extend(keep)
        self.stats["purged"] += n

    def export(self):
        return {"spots": {f"{a}>{b}": list(v) for (a, b), v in self.spots.items()},
                "roads": {f"{a[0]}>{a[1]}|{b[0]}>{b[1]}": list(v) for (a, b), v in self.roads.items()}}

    def load(self, data):
        """Seed from a saved map. Loaded points are re-tagged as 'map' at time 0: they were learned on an
        earlier, trusted drive, so a purge after a live incident (which removes one car's recent points)
        never touches them."""
        for k, v in (data.get("spots") or {}).items():
            a, b = k.split(">")
            self.spots[(a, b)] = deque([(x[0], x[1], f"map:{x[2]}", 0.0) for x in v], maxlen=300)
        for k, v in (data.get("roads") or {}).items():
            ka, kb = k.split("|")
            self.roads[(tuple(ka.split(">")), tuple(kb.split(">")))] = deque(
                [(x[0], f"map:{x[1]}", 0.0) for x in v], maxlen=200)

    # ---------------------------------------------------------------- per message
    @staticmethod
    def _ledger(st):
        lg = getattr(st, "ledger", None)
        if lg is None:
            lg = st.ledger = {"tower": None, "hos": deque(maxlen=12), "gps_len": 0.0, "wheel_m": 0.0,
                              "fixes": 0, "degraded": 0, "seconds": 0.0, "tyre_res": 0.0, "tyre_n": 0,
                              "rpm_res": 0.0, "rpm_n": 0, "rpm_fit": [0, 0.0, 0.0, 0.0, 0.0],
                              "last_fix": None, "tri": deque(maxlen=40), "last_audit": -1e18,
                              "purged_at": -1e18, "requested": False}
        return lg

    def request(self, st):
        self._ledger(st)["requested"] = True

    def update(self, det, st, msg, now, signals):
        """Called by the detector for every valid telemetry message. Returns audit events."""
        lg = self._ledger(st)
        gps, cell = msg["gps"], msg.get("cell") or {}
        can = msg.get("can") if isinstance(msg.get("can"), dict) else {}
        if not isinstance(cell, dict):
            cell = {}
        excl = getattr(st, "excluded", set())
        trusted = (not st.active and now >= st.suspicious_until and st.health >= 0.9 and not excl
                   and not st.last_signals.get("gps_degraded") and now - st.first_seen >= 60)
        lg["seconds"] += st.dt
        wheel = float(can["wheel_speed_kmh"]) if isinstance(can.get("wheel_speed_kmh"), (int, float)) else 0.0
        if "wheel" not in excl:
            lg["wheel_m"] += wheel / 3.6 * st.dt
        # CAN self-consistency residuals
        if (st.tyre_cold is not None and "tyres" not in excl and "wheel" not in excl
                and isinstance(msg.get("tyres_psi"), list) and len(msg["tyres_psi"]) == 4):
            exp = [c * (1 + st.heat) for c in st.tyre_cold]
            lg["tyre_res"] += sum(abs(p - e) for p, e in zip(msg["tyres_psi"], exp)) / 4.0
            lg["tyre_n"] += 1
        rpm = can.get("rpm")
        if isinstance(rpm, (int, float)) and "rpm" not in excl and "wheel" not in excl:
            f = lg["rpm_fit"]                     # online least squares rpm ~ a + b * wheel
            if trusted and f[0] < 2000:
                f[0] += 1
                f[1] += wheel
                f[2] += rpm
                f[3] += wheel * wheel
                f[4] += wheel * rpm
            if f[0] >= 60:
                n, sx, sy, sxx, sxy = f
                den = n * sxx - sx * sx
                if abs(den) > 1e-9:
                    b = (n * sxy - sx * sy) / den
                    a = (sy - b * sx) / n
                    lg["rpm_res"] += abs(rpm - (a + b * wheel))
                    lg["rpm_n"] += 1
        if gps.get("fix") is not True:
            lg["last_fix"] = None
            return []
        lat, lon = float(gps["lat"]), float(gps["lon"])
        # GPS distance in ~5 s steps while the wheels say the car moves: per-fix jitter would add
        # ~4 m per second at a red light, and per-second steps inflate the length at speed
        if lg["last_fix"] is None or wheel < 3.0:
            lg["last_fix"] = (lat, lon, now)
        elif now - lg["last_fix"][2] >= 5.0:
            lg["gps_len"] += haversine(lg["last_fix"][0], lg["last_fix"][1], lat, lon)
            lg["last_fix"] = (lat, lon, now)
        lg["fixes"] += 1
        if st.last_signals.get("gps_degraded") or getattr(st, "mp_like", False):
            lg["degraded"] += 1
        # three-tower position from the measurement report
        nb = cell.get("neighbors")
        if isinstance(nb, list) and isinstance(cell.get("tower_id"), str) and isinstance(cell.get("rssi_dbm"), (int, float)):
            pts = []
            for c in [{"tower_id": cell["tower_id"], "rssi_dbm": cell["rssi_dbm"]}] + nb[:5]:
                if isinstance(c, dict) and c.get("tower_id") in self.towers and \
                        isinstance(c.get("rssi_dbm"), (int, float)) and not isinstance(c.get("rssi_dbm"), bool):
                    t = self.towers[c["tower_id"]]
                    pts.append((t[0], t[1], rssi_to_m(c["rssi_dbm"], c["tower_id"])))
            tri = trilaterate(pts) if len(pts) >= 3 else None
            if tri is not None:
                d = haversine(lat, lon, tri[0], tri[1])
                lg["tri"].append((now, lat, lon, tri[0], tri[1], d))
                if trusted:
                    self.tri_err.append(d)
        # handover
        tid = cell.get("tower_id") if isinstance(cell.get("tower_id"), str) else None
        odo = float(can["odometer_km"]) * 1000.0
        fuel = can.get("fuel_l") if isinstance(can.get("fuel_l"), (int, float)) else None
        if tid and lg["tower"] and tid != lg["tower"]:
            key = (lg["tower"], tid)
            prev = lg["hos"][-1] if lg["hos"] else None
            rec = {"t": now, "from": lg["tower"], "to": tid, "key": key, "lat": lat, "lon": lon, "odo": odo,
                   "fuel": fuel, "gps_len": lg["gps_len"], "wheel_m": lg["wheel_m"], "fixes": lg["fixes"],
                   "degraded": lg["degraded"], "seconds": lg["seconds"], "tyre_res": lg["tyre_res"],
                   "tyre_n": lg["tyre_n"], "rpm_res": lg["rpm_res"], "rpm_n": lg["rpm_n"],
                   "trusted": trusted, "excl": sorted(excl)}
            lg["hos"].append(rec)
            if trusted:
                self._learn(st.vid, key, lat, lon, prev, odo, now)
        lg["tower"] = tid or lg["tower"]
        # a car found under attack must not keep teaching the map
        if "suspected_attack" in st.active and now - lg["purged_at"] > 300:
            lg["purged_at"] = now
            self.purge(st.vid, now - 900)
        # trigger
        suspicious = any(k in signals for k in ("dr_residual", "speed_mismatch", "tower_mismatch", "off_road",
                                                "altitude_mismatch", "position_jump", "gnss_anomaly",
                                                "osnma_lost", "creep_while_stopped"))
        trig = None
        if lg["requested"]:
            trig = "requested"
        elif suspicious and now - lg["last_audit"] >= SUSPICION_GAP_S:
            trig = "suspicion"
        elif self.random_p_per_s and self.rng.random() < self.random_p_per_s * st.dt:
            trig = "random"
        if trig is None or now - lg["last_audit"] < AUDIT_MIN_GAP_S and trig != "requested":
            return []
        lg["requested"] = False
        lg["last_audit"] = now
        return [self.audit(det, st, now, trig, lat, lon, odo, fuel)]

    # ---------------------------------------------------------------- the audit
    def audit(self, det, st, now, trigger, lat, lon, odo, fuel):
        lg = self._ledger(st)
        hos = [h for h in lg["hos"] if now - h["t"] <= SEGMENT_MAX_S]
        segments = []
        worst = {}
        totals_rows = []

        def note(feature, band):
            if BAND_RANK[band] > BAND_RANK.get(worst.get(feature, "n/a"), 0):
                worst[feature] = band

        # where each handover happened (bands use the MEDIAN over the window: one odd handover -
        # ping-pong, deep fade - is normal; a spoof offset persists across handovers)
        pos_z = []
        for h in hos:
            sp = self.spot(h["key"])
            zz = self.spot_z(h["key"], h["lat"], h["lon"], st.vid) if sp else None
            if sp and zz:
                z, d, ref = zz
                pos_z.append(z)
                h["_pos"] = {"expected": f"within {ref:.0f} m of other cars' handovers here "
                                         f"({sp[4]} cars, {sp[3]} handovers)",
                             "measured": f"{d:.0f} m from the nearest of them", "z": round(z, 1), "band": _band(z),
                             "spot": {"lat": round(sp[0], 6), "lon": round(sp[1], 6), "sigma_m": round(sp[2])}}
        if len(pos_z) >= 2:
            # median of the LAST three: a spoofed offset grows with time, so old handovers would dilute it,
            # while a median of three still shrugs off one odd handover
            recent_z = pos_z[-3:]
            zm = _median(recent_z)
            note("handover_position", _band(zm))
            totals_rows.append({"feature": "handover_position", "expected": "median under 2x the usual spread",
                                "measured": f"median {zm:.1f}x over the last {len(recent_z)} handovers",
                                "z": round(zm, 1), "band": _band(zm)})
        tot = {"gps": 0.0, "odo": 0.0, "wheel": 0.0, "road": 0.0, "road_var": 0.0, "dt": 0.0, "fuel_used": 0.0,
               "fuel_exp": 0.0, "t_exp": 0.0, "t_var": 0.0, "n": 0, "n_road": 0, "n_fuel": 0, "n_t": 0,
               "gps_ok": True, "excl": set(), "tyre": 0.0, "tyre_n": 0, "rpm": 0.0, "rpm_n": 0}
        for a, b in zip(hos, hos[1:]):
            dt = b["t"] - a["t"]
            rows = []
            d_gps, d_odo, d_wheel = b["gps_len"] - a["gps_len"], b["odo"] - a["odo"], b["wheel_m"] - a["wheel_m"]
            fixes, secs = b["fixes"] - a["fixes"], max(1.0, b["seconds"] - a["seconds"])
            degraded = b["degraded"] - a["degraded"]
            # sensors excluded now (a fault found since) are dropped for the whole window, not only
            # from the handovers recorded after the fault was flagged
            excl = set(a["excl"]) | set(b["excl"]) | set(getattr(st, "excluded", None) or ())
            tot["excl"] |= excl
            rd = self.road(a["key"], b["key"])
            ests = {}
            if "odo" not in excl:
                ests["odometer"] = (d_odo, 0.03 * d_odo + 20)
            if "wheel" not in excl:
                ests["wheel_distance"] = (d_wheel, 0.04 * d_wheel + 20)
            if rd:
                ests["learned_road"] = (rd[0], rd[1])
            if not ests:
                continue
            cons = _median([v[0] for v in ests.values()])
            for name, (val, sd) in ests.items():
                z = (val - cons) / sd
                rows.append({"feature": name, "expected": round(cons), "measured": round(val), "unit": "m",
                             "z": round(z, 1), "band": _band(z)})
            gps_ok = fixes >= 0.9 * secs and degraded <= 0.1 * max(fixes, 1)
            tot["gps_ok"] = tot["gps_ok"] and gps_ok
            if gps_ok:
                z = (d_gps - cons) / (0.05 * cons + 40)
                rows.append({"feature": "gps_distance", "expected": round(cons), "measured": round(d_gps),
                             "unit": "m", "z": round(z, 1), "band": _band(z)})
            else:
                rows.append({"feature": "gps_distance", "band": "skipped",
                             "note": "fix gaps or multipath in this segment"})
            tot["n"] += 1
            tot["gps"] += d_gps
            tot["odo"] += d_odo
            tot["wheel"] += d_wheel
            tot["dt"] += dt
            if rd:
                tot["road"] += rd[0]
                tot["road_var"] += rd[1] ** 2
                tot["n_road"] += 1
            if rd and "wheel" not in excl and d_wheel > 50:
                exp_t = rd[0] / (d_wheel / dt)
                sd_t = exp_t * rd[1] / rd[0] + 2.0
                z = (dt - exp_t) / sd_t
                rows.append({"feature": "arrival_time", "expected": round(exp_t), "measured": round(dt),
                             "unit": "s", "z": round(z, 1), "band": _band(z)})
                tot["t_exp"] += exp_t
                tot["t_var"] += sd_t ** 2
                tot["n_t"] += 1
            if a["fuel"] is not None and b["fuel"] is not None and "fuel" not in excl:
                used = a["fuel"] - b["fuel"]
                exp_f = cons / 1000 * FUEL_L_PER_KM + dt / 3600 * FUEL_IDLE_L_PER_H
                rows.append({"feature": "fuel", "expected": round(exp_f, 3), "measured": round(used, 3), "unit": "L"})
                tot["fuel_used"] += used
                tot["fuel_exp"] += exp_f
                tot["n_fuel"] += 1
            tot["tyre"] += b["tyre_res"] - a["tyre_res"]
            tot["tyre_n"] += b["tyre_n"] - a["tyre_n"]
            tot["rpm"] += b["rpm_res"] - a["rpm_res"]
            tot["rpm_n"] += b["rpm_n"] - a["rpm_n"]
            seg = {"from_cell": a["to"], "to_cell": b["to"], "start": int(a["t"] * 1000), "end": int(b["t"] * 1000),
                   "seconds": round(dt), "rows": rows}
            if "_pos" in b:
                seg["handover"] = {"at_cell": f"{b['from']} -> {b['to']}", **b["_pos"],
                                   "gps": {"lat": round(b["lat"], 6), "lon": round(b["lon"], 6)}}
            segments.append(seg)
        # window totals decide the distance / time / fuel / CAN bands
        if tot["n"]:
            ests = {}
            if "odo" not in tot["excl"]:
                ests["odometer"] = (tot["odo"], 0.03 * tot["odo"] + 30)
            if "wheel" not in tot["excl"]:
                ests["wheel_distance"] = (tot["wheel"], 0.04 * tot["wheel"] + 30)
            if tot["n_road"] == tot["n"]:
                ests["learned_road"] = (tot["road"], math.sqrt(tot["road_var"]))
            cons = _median([v[0] for v in ests.values()]) if ests else None
            for name, (val, sd) in ests.items():
                z = (val - cons) / sd
                note(name, _band(z))
                totals_rows.append({"feature": name, "expected": round(cons), "measured": round(val), "unit": "m",
                                    "z": round(z, 1), "band": _band(z)})
            if cons and tot["gps_ok"]:
                z = (tot["gps"] - cons) / (0.05 * cons + 60)
                note("gps_distance", _band(z))
                totals_rows.append({"feature": "gps_distance", "expected": round(cons), "measured": round(tot["gps"]),
                                    "unit": "m", "z": round(z, 1), "band": _band(z)})
            if tot["n_t"] == tot["n"] and tot["n_t"]:
                z = (tot["dt"] - tot["t_exp"]) / math.sqrt(tot["t_var"])
                note("arrival_time", _band(z))
                totals_rows.append({"feature": "arrival_time", "expected": round(tot["t_exp"]),
                                    "measured": round(tot["dt"]), "unit": "s", "z": round(z, 1), "band": _band(z)})
            if tot["n_fuel"] and cons and cons > 1500:
                z = (tot["fuel_used"] - tot["fuel_exp"]) / (0.35 * tot["fuel_exp"] + 0.12)
                note("fuel", _band(z))
                totals_rows.append({"feature": "fuel", "expected": round(tot["fuel_exp"], 3),
                                    "measured": round(tot["fuel_used"], 3), "unit": "L", "z": round(z, 1),
                                    "band": _band(z)})
            if tot["tyre_n"] >= 20:
                r = tot["tyre"] / tot["tyre_n"]
                z = r / 0.4
                note("tyres", _band(z))
                totals_rows.append({"feature": "tyres", "expected": "within 0.4 psi of the heat model",
                                    "measured": f"{r:.2f} psi average", "z": round(z, 1), "band": _band(z)})
            if tot["rpm_n"] >= 20:
                r = tot["rpm"] / tot["rpm_n"]
                z = r / 60.0
                note("rpm", _band(z))
                totals_rows.append({"feature": "rpm", "expected": "within 60 rpm of this car's speed model",
                                    "measured": f"{r:.0f} rpm average", "z": round(z, 1), "band": _band(z)})
        # three-tower position over the window
        # cell trilateration is coarse and its error is skewed (tower geometry, fading), so the
        # scale is the fleet's own spread: distance above the fleet median in units of (p90 - p50)/1.28
        sig_tri = _median(list(self.tri_err)) if len(self.tri_err) >= 30 else None
        tri = [x for x in lg["tri"] if now - x[0] <= SEGMENT_MAX_S]
        tri_row = None
        if sig_tri and len(tri) >= 4:
            errs = sorted(self.tri_err)
            p90 = errs[int(0.9 * (len(errs) - 1))]
            scale = max(100.0, (p90 - sig_tri) / 1.28)
            recent = tri[-6:]
            med = _median([x[5] for x in recent])
            z = (med - sig_tri) / scale
            note("trilateration", _band(z))
            tri_row = {"feature": "trilateration", "expected": f"about {sig_tri:.0f} m (fleet median)",
                       "measured": f"{med:.0f} m between GPS and the three-tower fix", "z": round(z, 1),
                       "band": _band(z), "points": [{"gps": {"lat": round(x[1], 6), "lon": round(x[2], 6)},
                                                     "cells": {"lat": round(x[3], 6), "lon": round(x[4], 6)}}
                                                    for x in recent]}
        # diagnosis: who disagrees with whom
        rank = lambda names: max([BAND_RANK.get(worst.get(n, "n/a"), 0) for n in names] + [0])  # noqa: E731
        g, c = rank(GNSS), rank(CAN)
        net = rank(("learned_road", "arrival_time"))
        tampered = bool(getattr(st, "sig_bad", None))
        if g >= 2 and c < 2:
            diagnosis = "gps_spoofing_suspected"
            text = "GPS disagrees with the car's own sensors and the cell network, which agree with each other"
        elif c >= 2 and g < 2:
            diagnosis = "sensor_tampering" if tampered else "sensor_fault"
            text = ("vehicle sensors disagree with each other while GPS and the network agree"
                    + ("; signatures failed" if tampered else ""))
        elif c >= 2 and g >= 2:
            diagnosis = "multiple_inconsistent"
            text = "GPS and vehicle sensors both inconsistent: the telematics unit may be compromised"
        elif not segments and not tri_row:
            diagnosis = "insufficient_data"
            text = "not enough cell handovers yet in this trip"
        else:
            diagnosis = "consistent"
            text = "every feature agrees within its normal error"
        top = max([g, c, net] + [0])
        verdict = {0: "consistent", 1: "consistent", 2: "evidence", 3: "inconsistent"}[top] \
            if diagnosis != "insufficient_data" else "insufficient_data"
        if diagnosis == "gps_spoofing_suspected":
            st.audit_until = now + 180.0
            st.audit_strength = 1.0 if g >= 3 else 0.6
            if getattr(det, "challenges", None) is not None:
                st.challenge_requested = True           # confirm with fresh, truthful cell readings
        elif diagnosis == "sensor_fault":
            st.audit_can_until = now + 180.0
        self.stats["audits"] += 1
        self.stats[verdict] += 1
        body = {"type": "trip_audit", "source": "shadowcheck-detector", "audit_id": str(uuid.uuid4()),
                "vehicle_id": st.vid, "ts": int(now * 1000), "trigger": trigger, "verdict": verdict,
                "diagnosis": diagnosis, "summary": text, "features": worst, "totals": totals_rows,
                "segments": segments[-6:],
                "trilateration": tri_row, "handovers_in_window": len(hos),
                "learned_spots": sum(1 for k in self.spots if self.spot(k)),
                "position": {"lat": round(lat, 6), "lon": round(lon, 6)}}
        canon = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
        h = hashlib.sha256((self.chain_head + canon).encode()).hexdigest()
        body["chain"] = {"prev": self.chain_head, "hash": h}
        self.chain_head = h
        body["msg_id"] = str(uuid.uuid4())
        return body
