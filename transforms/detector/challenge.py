"""
ShadowCheck challenge-response loop.

When something looks wrong - or at random, so an attacker can never tell when they are being
checked - the server asks a car for extra readings it does not normally stream. The answer
comes over the cellular channel from the car's own modem and CAN bus, which a GNSS spoofer
does not control:

  tower_neighbors   serving + neighbouring cells with signal strength (RSSI)
  odometer / wheel_speed / imu_burst / fuel / tyres   (CAN / IMU, deeper requests)

Verdict: each neighbour's RSSI is turned into a distance with a path-loss model and compared
with the distance from the car's REPORTED GPS position to that tower. A spoofed position far
from the real one cannot match the towers the car actually hears.

Cost controls (a challenge costs cellular data and server work):
  - global token budget per minute, with a reserve that random spot-checks may not use
  - per car: one open challenge at a time, a minimum gap, and a cap per 10 minutes
  - risk-based priority: confirm attacks > check GPS-type faults > early warning > spot-check
  - stepwise escalation: an inconclusive answer earns a fuller request next time
  - timeouts: one retry; two unanswered challenges in a row become weak evidence

Hidden reactions: the outgoing challenge is identical whatever triggered it (spot-check or
suspicion), so a car cannot learn from the request that it is under suspicion.

Limits (state them honestly): RSSI ranging resolves hundreds of metres, not tens - it catches
km-scale lies and helps on slow drifts that have grown past ~0.5 km. The path-loss constants
must be calibrated per network; the simulator uses the same model with 3 dB slow fading and
1 dB noise, which is optimistic compared with real-world city shadowing (6-8 dB).
"""

import hmac
import json
import math
import random
import uuid
from collections import deque

from radio import rssi_to_m

RANGE_N10 = 25.0          # path-loss slope (10 x exponent) used to turn RSSI into distance
RANGE_SIGMA_DB = 3.2
CONFIRM_AFTER_S = 15.0    # a failed challenge is re-asked after this long (shadow fading tau ~10 s)      # shadow fading 3 dB + fast noise 1 dB

LEVEL1 = ["tower_neighbors", "odometer", "wheel_speed"]
LEVEL2 = LEVEL1 + ["imu_burst", "fuel", "tyres"]

KINEMATIC_GPS = {"dr_residual", "speed_mismatch", "tower_mismatch", "off_road", "altitude_mismatch",
                 "engine_vs_gps"}
SIGNATURE = {"position_jump", "gnss_anomaly", "clock_anomaly", "creep_while_stopped",
             "jump_while_stopped", "osnma_lost", "challenge_failed"}


def _haversine(lat1, lon1, lat2, lon2):
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * 6371000.0 * math.asin(math.sqrt(min(1.0, a)))


class ChallengeManager:
    def __init__(self, towers, budget_per_min=6.0, reserve=2.0, spot_every_s=600.0,
                 min_gap_s=45.0, max_per_10min=4, timeout_s=10.0, fail_hold_s=120.0,
                 rng=None, log=print):
        self.towers = towers                       # tower_id -> (lat, lon, range_m)
        self.capacity = float(budget_per_min)
        self.tokens = float(budget_per_min)
        self.refill_per_s = float(budget_per_min) / 60.0
        self.reserve = float(reserve)
        self.spot_p = 1.0 / spot_every_s if spot_every_s > 0 else 0.0
        self.min_gap_s = min_gap_s
        self.max_per_10min = max_per_10min
        self.timeout_s = timeout_s
        self.fail_hold_s = fail_hold_s
        self.rng = rng or random.Random()
        self.log = log
        self.last_refill = None
        self.pending = {}                          # challenge_id -> record
        self.cars = {}                             # vid -> per-car record
        self.stats = {"sent": 0, "spot": 0, "passed": 0, "failed": 0, "inconclusive": 0, "disagrees": 0,
                      "no_response": 0, "denied_budget": 0, "denied_cap": 0}

    # -- budget -------------------------------------------------------------
    def _refill(self, now):
        if self.last_refill is not None:
            self.tokens = min(self.capacity, self.tokens + (now - self.last_refill) * self.refill_per_s)
        self.last_refill = now

    def _car(self, vid):
        c = self.cars.get(vid)
        if c is None:
            c = self.cars[vid] = {"last": -1e18, "times": deque(), "level": 1, "noresp": 0,
                                  "open": None}
        return c

    # -- per-message hook -----------------------------------------------------
    def tick(self, det, st, msg, now, signals):
        self._refill(now)
        out = self._timeouts(det, now)
        trigger = self._trigger(st, signals)
        if trigger is None and self.spot_p and self.rng.random() < self.spot_p:
            trigger = "spot_check"
        if trigger is None:
            return out
        c = self._car(st.vid)
        if c["open"] is not None:
            return out
        gap = self.min_gap_s if trigger not in ("attack_confirm",) else 2 * self.min_gap_s
        if now - c["last"] < gap:
            return out
        while c["times"] and now - c["times"][0] > 600:
            c["times"].popleft()
        if len(c["times"]) >= self.max_per_10min:
            self.stats["denied_cap"] += 1
            return out
        need = 1.0 if trigger != "spot_check" else 1.0 + self.reserve
        if self.tokens < need:
            self.stats["denied_budget"] += 1
            return out
        level = 2 if trigger in ("attack_confirm", "audit_confirm", "failure_confirm") or c["level"] >= 2 else 1
        out += self._issue(st, now, trigger, level)
        return out

    @staticmethod
    def _trigger(st, signals):
        if getattr(st, "challenge_confirm_pending", False):
            return "failure_confirm"
        if "suspected_attack" in st.active:
            return "attack_confirm"
        if getattr(st, "challenge_requested", False):
            return "audit_confirm"                 # the trip audit wants fresh, truthful cell readings
        gps_kin = any(k in KINEMATIC_GPS for k in signals)
        signature = any(k in SIGNATURE for k in signals)
        if "sensor_fault" in st.active and gps_kin and not signature:
            return "fault_check"                   # receiver fault - or a spoof that looks like one?
        if gps_kin:
            return "early_warning"
        return None

    def _issue(self, st, now, trigger, level, retry_of=None):
        cid = str(uuid.uuid4())
        request = list(LEVEL2 if level >= 2 else LEVEL1)
        self.rng.shuffle(request)
        c = self._car(st.vid)
        if trigger == "audit_confirm":
            st.challenge_requested = False
        c["last"] = now
        c["times"].append(now)
        c["open"] = cid
        self.tokens -= 1.0
        self.stats["sent"] += 1
        if trigger == "spot_check":
            self.stats["spot"] += 1
        self.pending[cid] = {"vid": st.vid, "sent": now, "trigger": trigger, "level": level,
                             "request": request, "retries": 0 if retry_of is None else 1}
        st.challenge_state = {"state": "verifying", "ts": int(now * 1000)}
        # identical message whatever the trigger: no reason, no level
        return [{"msg_id": str(uuid.uuid4()), "type": "challenge", "challenge_id": cid,
                 "vehicle_id": st.vid, "ts": int(now * 1000), "request": request}]

    # -- timeouts ---------------------------------------------------------------
    def _timeouts(self, det, now):
        out = []
        for cid, rec in list(self.pending.items()):
            if now - rec["sent"] < self.timeout_s:
                continue
            del self.pending[cid]
            st = det.vehicles.get(rec["vid"])
            c = self._car(rec["vid"])
            c["open"] = None
            if st is None:
                continue
            if rec["retries"] == 0 and self.tokens >= 1.0:
                out += self._issue(st, now, rec["trigger"], rec["level"], retry_of=cid)
                continue
            c["noresp"] += 1
            self.stats["no_response"] += 1
            st.challenge_confirm_pending = False
            if c["noresp"] >= 2:
                st.challenge_noresp_until = now + self.fail_hold_s
            st.challenge_state = {"state": "no_response", "ts": int(now * 1000)}
            out.append(self._result(rec, cid, now, "no_response",
                                    f"no answer within {self.timeout_s:.0f}s (twice)", []))
        return out

    # -- responses --------------------------------------------------------------
    def on_response(self, det, msg, now):
        cid = msg.get("challenge_id")
        rec = self.pending.get(cid) if isinstance(cid, str) and len(cid) <= 64 else None
        if rec is None:
            self.stats["ignored_unknown"] = self.stats.get("ignored_unknown", 0) + 1
            return []                              # unknown, expired or already answered (replay)
        if msg.get("vehicle_id") != rec["vid"]:
            # answered by the wrong car: ignored WITHOUT consuming the real car's challenge
            self.stats["ignored_wrong_vehicle"] = self.stats.get("ignored_wrong_vehicle", 0) + 1
            return []
        data = msg.get("data") if isinstance(msg.get("data"), dict) else {}
        auth = getattr(det, "auth", None)
        if auth is not None and auth.enabled:
            sig = msg.get("sig")
            body = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=True)
            good = isinstance(sig, str) and hmac.compare_digest(sig, auth.mac(rec["vid"], "challenge", cid, body))
            if not good:
                # forged / unsigned answer: does NOT consume the challenge (the real car can still answer),
                # but is recorded - a forged answer is evidence on its own
                self.stats["forged"] = self.stats.get("forged", 0) + 1
                st = det.vehicles.get(rec["vid"])
                if st is not None:
                    st.challenge_fail_until = now + self.fail_hold_s
                return [self._result(rec, cid, now, "forged",
                                     "challenge answer has no valid signature: forged or replayed", [])]
        self.pending.pop(cid, None)
        st = det.vehicles.get(rec["vid"])
        c = self._car(rec["vid"])
        c["open"] = None
        c["noresp"] = 0
        if st is None or st.prev_fix is None:
            return []
        _, lat, lon, _ = st.prev_fix
        result, detail, towers = self.judge(lat, lon, data.get("tower_neighbors"))
        # every requested measurement is checked, not only the cells: the answer travels a separate
        # path, so a telemetry stream altered in transit disagrees with it
        mism = self.check_readings(st, data, rec["request"], now)
        if mism:
            result, detail = "failed", "challenge readings contradict the telemetry: " + "; ".join(mism)
        # one failed challenge can be bad luck (three cells in a deep fade together, ~1 in 10^4 answers):
        # a failure only counts once a second, independent challenge >=15 s later (fading decorrelated)
        # fails too. The first failure is reported as "disagrees" and asks for the confirmation.
        # The same goes for a "disagrees" answer to an audit's confirmation request, because that one
        # turns a trip audit into an alert.
        first_strike = False
        if not getattr(st, "challenge_confirm_pending", False):
            if result == "failed" or (result == "disagrees" and rec["trigger"] == "audit_confirm"):
                st.challenge_confirm_pending = True
                first_strike = True
                result, detail = "disagrees", detail + "; confirming with a second challenge"
                c["last"] = now - self.min_gap_s + CONFIRM_AFTER_S
        else:
            st.challenge_confirm_pending = False
        self.stats[result] += 1
        if result == "failed":
            st.challenge_fail_until = now + self.fail_hold_s
            c["level"] = 1
        elif result == "disagrees" and first_strike:
            c["level"] = 2                         # evidence only once the second challenge agrees
        elif result == "disagrees":
            # mild but real disagreement: never an alert alone, it confirms a trip audit
            st.challenge_disagree_until = now + self.fail_hold_s
            c["level"] = 2
        elif result == "passed":
            c["level"] = 1
        else:
            c["level"] = 2                         # escalate next time
            c["last"] = now - self.min_gap_s + 20  # and allow it a little sooner
        st.challenge_state = {"state": result, "ts": int(now * 1000), "detail": detail}
        return [self._result(rec, cid, now, result, detail, towers)]

    @staticmethod
    def check_readings(st, data, request, now):
        """Compare the challenge's sensor readings with the latest telemetry from the same car.
        Returns a list of human-readable mismatches (empty = consistent or nothing to compare)."""
        last = getattr(st, "last_reading", None)
        if not last:
            return []
        t, wheel, odo, fuel, tyres, yaws = last
        age = max(0.0, now - t) + 1.0
        out = []

        def num(v):
            return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)
        if "wheel_speed" in request and "wheel_speed_kmh" in data:
            w = data["wheel_speed_kmh"]
            if not num(w) or abs(w - wheel) > max(6.0, 0.15 * wheel) + 3.0 * 3.6 * age:
                out.append(f"wheel speed {w} vs {wheel:.0f} km/h in telemetry")
        if "odometer" in request and "odometer_km" in data and odo is not None:
            o = data["odometer_km"]
            if not num(o) or not (odo - 0.02 <= o <= odo + 0.05 * age + 0.05):
                out.append(f"odometer {o} vs {odo:.3f} km in telemetry")
        if "fuel" in request and "fuel_l" in data and fuel is not None:
            f = data["fuel_l"]
            if not num(f) or abs(f - fuel) > 0.6:
                out.append(f"fuel {f} vs {fuel:.2f} L in telemetry")
        if "tyres" in request and isinstance(data.get("tyres_psi"), list) and tyres:
            got = data["tyres_psi"]
            if len(got) != len(tyres) or not all(num(x) for x in got):
                out.append("tyre readings malformed")
            elif max(abs(a - b) for a, b in zip(got, tyres)) > 1.5:
                out.append(f"tyres {got} vs {tyres} psi in telemetry")
        if "imu_burst" in request and isinstance(data.get("imu_burst"), list) and len(yaws) >= 3:
            ys = [x.get("yaw_rate_dps") for x in data["imu_burst"][-5:] if isinstance(x, dict)]
            ys = [y for y in ys if num(y)]
            tm = sum(yaws) / len(yaws)
            # same last ~5 s on both sides; turns change the rate within a second, hence the slack
            if len(ys) >= 3 and abs(sum(ys) / len(ys) - tm) > 5.0 + 0.3 * abs(tm):
                out.append("IMU burst disagrees with the yaw rate in telemetry")
        return out

    def judge(self, lat, lon, neighbours):
        """Compare RSSI-implied distances with the distances from the reported GPS position."""
        if not isinstance(neighbours, list):
            return "inconclusive", "no neighbour-cell data in the answer", []
        rows, bad, good = [], 0, 0
        for n in neighbours[:6]:
            if not isinstance(n, dict):
                continue
            tid, rssi = n.get("tower_id"), n.get("rssi_dbm")
            t = self.towers.get(tid) if isinstance(tid, str) else None
            if (t is None or not isinstance(rssi, (int, float)) or isinstance(rssi, bool)
                    or not math.isfinite(rssi) or not -140.0 <= rssi <= -20.0):
                continue                           # NaN / inf / absurd values are ignored, never judged
            d_rssi = rssi_to_m(float(rssi), tid)
            d_gps = _haversine(lat, lon, t[0], t[1])
            err = abs(d_gps - d_rssi)
            rows.append({"tower_id": tid, "rssi_dbm": rssi, "d_rssi_m": round(d_rssi),
                         "d_gps_m": round(d_gps)})
            # signal-strength ranging is rough (3 dB fading = +/-35% per cell in the simulator, worse in
            # real cities): only call a cell "disagreeing" when it's off by more than its whole distance
            if err > max(700.0, 1.0 * d_rssi):
                bad += 1
            elif err < max(300.0, 0.5 * d_rssi):
                good += 1
        if len(rows) < 2:
            return "inconclusive", "fewer than two known neighbour cells", rows
        # joint test: in log-distance terms each cell's error is ~N(0, RANGE_SIGMA_DB) (shadow fading
        # plus fast noise), so the sum of squared errors over k cells is chi-square with k dof.
        # Calibrated on a clean fleet: chi2/k > 3.0 happens in ~2-4% of honest answers, so it is only
        # ever supporting evidence ("disagrees"); > 6.0 is a clear failure.
        # distances floored at 150 m: next to a tower, 40 m vs 120 m is a large ratio but means nothing
        e = [RANGE_N10 * math.log10(max(r["d_gps_m"], 150.0) / max(r["d_rssi_m"], 150.0)) for r in rows]
        chi = sum(x * x for x in e) / (RANGE_SIGMA_DB ** 2) / len(e)
        for r, x in zip(rows, e):
            r["err_db"] = round(x, 1)
        if bad >= 2 or (len(rows) >= 3 and chi > 6.0):
            worst = max(abs(r["d_gps_m"] - r["d_rssi_m"]) for r in rows)
            return "failed", (f"{bad} of {len(rows)} cells disagree with the GPS position "
                              f"(worst by {worst / 1000:.1f} km)"), rows
        if len(rows) >= 3 and chi > 3.0:
            return "disagrees", (f"cell signal strengths fit the GPS position poorly "
                                 f"(score {chi:.1f}, honest cars stay under 3)"), rows
        if good >= 2:
            return "passed", f"{good} of {len(rows)} cells agree with the GPS position", rows
        return "inconclusive", "cell distances neither confirm nor contradict the GPS position", rows

    @staticmethod
    def _result(rec, cid, now, result, detail, towers):
        return {"msg_id": str(uuid.uuid4()), "type": "challenge_result", "source": "shadowcheck-detector",
                "challenge_id": cid, "vehicle_id": rec["vid"], "ts": int(now * 1000),
                "trigger": rec["trigger"], "level": rec["level"], "result": result,
                "detail": detail, "towers": towers}
