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
must be calibrated per network; the simulator uses the same model with 2 dB noise, which is
optimistic compared with real-world shadowing (6-8 dB).
"""

import math
import random
import uuid
from collections import deque

# path-loss model: rssi = P0 - 10*n*log10(d/d0)   (same family the simulator uses)
PL_P0_DBM = -55.0
PL_N10 = 25.0          # 10 * path-loss exponent
PL_D0_M = 50.0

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


def rssi_to_m(rssi):
    return PL_D0_M * 10 ** ((PL_P0_DBM - rssi) / PL_N10)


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
        self.stats = {"sent": 0, "spot": 0, "passed": 0, "failed": 0, "inconclusive": 0,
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
        gap = self.min_gap_s if trigger != "attack_confirm" else 2 * self.min_gap_s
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
        level = 2 if trigger == "attack_confirm" or c["level"] >= 2 else 1
        out += self._issue(st, now, trigger, level)
        return out

    @staticmethod
    def _trigger(st, signals):
        if "suspected_attack" in st.active:
            return "attack_confirm"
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
            if c["noresp"] >= 2:
                st.challenge_noresp_until = now + self.fail_hold_s
            st.challenge_state = {"state": "no_response", "ts": int(now * 1000)}
            out.append(self._result(rec, cid, now, "no_response",
                                    f"no answer within {self.timeout_s:.0f}s (twice)", []))
        return out

    # -- responses --------------------------------------------------------------
    def on_response(self, det, msg, now):
        cid = msg.get("challenge_id")
        rec = self.pending.pop(cid, None) if isinstance(cid, str) else None
        if rec is None:
            return []                              # unknown, late or replayed: ignore
        if msg.get("vehicle_id") != rec["vid"]:
            return []                              # answered by the wrong car
        st = det.vehicles.get(rec["vid"])
        c = self._car(rec["vid"])
        c["open"] = None
        c["noresp"] = 0
        if st is None or st.prev_fix is None:
            return []
        data = msg.get("data") if isinstance(msg.get("data"), dict) else {}
        _, lat, lon, _ = st.prev_fix
        result, detail, towers = self.judge(lat, lon, data.get("tower_neighbors"))
        self.stats[result] += 1
        if result == "failed":
            st.challenge_fail_until = now + self.fail_hold_s
            c["level"] = 1
        elif result == "passed":
            c["level"] = 1
        else:
            c["level"] = 2                         # escalate next time
            c["last"] = now - self.min_gap_s + 20  # and allow it a little sooner
        st.challenge_state = {"state": result, "ts": int(now * 1000), "detail": detail}
        return [self._result(rec, cid, now, result, detail, towers)]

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
            if t is None or not isinstance(rssi, (int, float)) or isinstance(rssi, bool):
                continue
            d_rssi = rssi_to_m(float(rssi))
            d_gps = _haversine(lat, lon, t[0], t[1])
            err = abs(d_gps - d_rssi)
            rows.append({"tower_id": tid, "rssi_dbm": rssi, "d_rssi_m": round(d_rssi),
                         "d_gps_m": round(d_gps)})
            if err > max(400.0, 0.6 * d_rssi):
                bad += 1
            elif err < max(250.0, 0.4 * d_rssi):
                good += 1
        if len(rows) < 2:
            return "inconclusive", "fewer than two known neighbour cells", rows
        if bad >= 2:
            worst = max(abs(r["d_gps_m"] - r["d_rssi_m"]) for r in rows)
            return "failed", (f"{bad} of {len(rows)} cells disagree with the GPS position "
                              f"(worst by {worst / 1000:.1f} km)"), rows
        if good >= 2:
            return "passed", f"{good} of {len(rows)} cells agree with the GPS position", rows
        return "inconclusive", "cell distances neither confirm nor contradict the GPS position", rows

    @staticmethod
    def _result(rec, cid, now, result, detail, towers):
        return {"msg_id": str(uuid.uuid4()), "type": "challenge_result", "source": "shadowcheck-detector",
                "challenge_id": cid, "vehicle_id": rec["vid"], "ts": int(now * 1000),
                "trigger": rec["trigger"], "level": rec["level"], "result": result,
                "detail": detail, "towers": towers}
