"""
ShadowCheck maintenance module: catch broken hardware fast, and keep its data out of the
security checks so a dying sensor can't raise a fake "spoofing" alert.

Per car, per sensor, fast fault detectors on the raw readings:

  wheel speed  reads ~0 while the engine is clearly driving (rpm high)          ~3 s
  odometer     frozen while the wheels turn; or disagrees with wheel speed x time ~10-60 s
  gyro (IMU)   steady turn rate while clean GPS says the car drives straight     ~30-60 s
  tyre sensor  one tyre's value frozen while the others keep changing            ~20 s
  fuel sender  level frozen over 3+ km of driving                                 ~3 km
  rpm sensor   engine speed frozen while the road speed changes                   ~8 s
  (GPS frozen / no fix, tyre pressure loss and fuel loss come from the detector's own checks)

A flagged sensor is EXCLUDED from the checks that depend on it until it has been healthy again
for a while, and a maintenance ticket is opened (component, severity, evidence, action); it is
resolved after the fault has been absent for TICKET_RESOLVE_S.
"""
import uuid
from collections import deque

HOLD_S = 30.0               # a fault stays flagged this long after its symptom stops
TICKET_RESOLVE_S = 60.0     # ticket resolves after this long without the fault

# fault signal -> (component, sensor key excluded, severity, recommended action)
FAULTS = {
    "wheel_sensor_fault": ("wheel-speed sensor", "wheel", "high",
                           "inspect the wheel-speed (ABS) sensor, tone ring and wiring"),
    "odometer_fault": ("odometer source", "odo", "medium",
                       "check the transmission speed sensor / instrument cluster odometer"),
    "gyro_fault": ("motion sensor (gyro)", "gyro", "medium",
                   "recalibrate or replace the IMU in the telematics unit"),
    "tyre_sensor_fault": ("tyre-pressure sensor", "tyres", "low", "replace the TPMS sensor on that wheel"),
    "fuel_sensor_fault": ("fuel-level sender", "fuel", "low", "check the fuel-level sender and its connector"),
    "rpm_sensor_fault": ("engine-speed sensor", "rpm", "medium",
                         "check the crankshaft-position / engine-speed signal"),
    "gps_frozen": ("GNSS receiver", "gps", "high", "reset or replace the GNSS receiver"),
    "gps_dropout": ("GNSS antenna / receiver", "gps", "high", "check the GNSS antenna, cable and receiver"),
    "tyre_pressure_loss": ("tyre", None, "high", "inspect the tyre for a puncture or valve leak; refill"),
    "fuel_loss": ("fuel system", None, "high", "inspect for a fuel leak or siphoning"),
    "odometer_rollback": ("odometer / instrument cluster", "odo", "high",
                          "odometer went backwards: inspect for rollback fraud or a replaced cluster"),
    "tyre_reading_jump": ("tyre-pressure sensor", None, "medium",
                          "a TPMS reading jumped instantly: check the sensor / receiver for tampering"),
    "fuel_reading_rise": ("fuel-level sender", None, "medium",
                          "fuel level rose while driving: check the sender, or the data path for tampering"),
    "imu_accel_fault": ("motion sensor (accelerometer)", None, "medium",
                        "recalibrate or replace the IMU in the telematics unit"),
    "can_inconsistent": ("vehicle data (CAN)", None, "medium",
                         "trip audit found odometer / wheel / fuel readings disagreeing: check those sensors"),
}


def _num(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool)


class Maintenance:
    def __init__(self):
        self.stats = {"opened": 0, "resolved": 0}

    @staticmethod
    def _state(st):
        m = getattr(st, "maint", None)
        if m is None:
            m = st.maint = {"wheel_n": 0, "odo_n": 0, "last_odo": None, "odo_win": deque(),
                            "gyro_win": deque(maxlen=60), "tyre_same": [0, 0, 0, 0], "tyre_last": None,
                            "tyre_changed": deque(maxlen=20), "fuel_last": None, "fuel_odo": None,
                            "rpm_same": 0, "rpm_last": None,
                            "flag_until": {}, "evidence": {}, "tickets": {}, "sig_excl": {}}
        return m

    # ---------------------------------------------------------------- detectors
    def check(self, st, msg, now, gps_trusted, gps_heading_rate, gps_kmh, absent=frozenset()):
        """Run the fast detectors on this message. Returns {fault_signal: strength}.
        `absent`: sensors the vehicle does not have (fleet profile); their detectors are skipped."""
        m = self._state(st)
        can = msg.get("can") if isinstance(msg.get("can"), dict) else {}
        imu = msg.get("imu") if isinstance(msg.get("imu"), dict) else {}
        has_wheel, has_odo = "wheel" not in absent, "odo" not in absent
        wheel = float(can["wheel_speed_kmh"]) if _num(can.get("wheel_speed_kmh")) else 0.0
        odo_m = float(can["odometer_km"]) * 1000.0 if _num(can.get("odometer_km")) else 0.0
        rpm = float(can["rpm"]) if _num(can.get("rpm")) and "rpm" not in absent else None
        found = {}

        # wheel-speed sensor: ~0 while the engine is driving the car
        if has_wheel and rpm is not None and wheel < 1.0 and rpm > 1400 and not self._flagged(m, "rpm_sensor_fault", now):
            m["wheel_n"] += 1
        else:
            m["wheel_n"] = 0
        if m["wheel_n"] >= 3:
            found["wheel_sensor_fault"] = f"wheel speed {wheel:.0f} km/h while the engine runs at {rpm:.0f} rpm"

        # accelerometer vs d(wheel speed)/dt over ~30 consecutive messages (bias, frozen, fake)
        acc = imu.get("accel_long_ms2") if isinstance(imu, dict) else None
        aw = m.setdefault("acc_win", deque(maxlen=30))
        seq_a = msg.get("seq") if _num(msg.get("seq")) else None
        if has_wheel and "accel" not in absent and _num(acc) and seq_a is not None and "wheel" not in self.excluded(st, now):
            if aw and 1 <= seq_a - aw[-1][0] <= 2:
                dv = (wheel - aw[-1][1]) / 3.6 / (seq_a - aw[-1][0])
                aw.append((seq_a, wheel, float(acc) - dv))
            else:
                aw.clear()
                aw.append((seq_a, wheel, 0.0))
            if len(aw) == aw.maxlen:
                bias = sum(x[2] for x in list(aw)[1:]) / (len(aw) - 1)
                if abs(bias) > 1.0:
                    found["imu_accel_fault"] = (f"accelerometer reads {bias:+.1f} m/s2 more than the wheel "
                                                f"speed changes")
        # odometer: frozen while wheels turn, or disagrees with wheel speed x time
        if has_wheel and has_odo and m["last_odo"] is not None and wheel > 15 and abs(odo_m - m["last_odo"]) < 0.5:
            m["odo_n"] += 1
        else:
            m["odo_n"] = 0
        m["last_odo"] = odo_m
        # integrate wheel speed between CONSECUTIVE messages only (by sequence number, 1 Hz): a dropped,
        # rejected or late message would otherwise leave a hole in the wheel distance while the odometer
        # still covers the whole time - that hole looked like a broken odometer
        seq = msg.get("seq") if _num(msg.get("seq")) else None
        win = m["odo_win"]
        if win and (seq is None or win[-1][3] is None or not 1 <= seq - win[-1][3] <= 2):
            win.clear()                                  # gap, reorder or reset: start a fresh window
        step = 0.0
        if win:
            step = (win[-1][4] + wheel) / 2 / 3.6 * (seq - win[-1][3])
        win.append((now, odo_m, step, seq, wheel))
        while win and now - win[0][0] > 60:
            win.popleft()
        if m["odo_n"] >= 10:
            found["odometer_fault"] = f"odometer frozen at {odo_m / 1000:.3f} km while driving at {wheel:.0f} km/h"
        elif has_wheel and has_odo and len(win) >= 40 and not self._flagged(m, "wheel_sensor_fault", now):
            by_wheel = sum(x[2] for x in list(win)[1:])
            by_odo = m["odo_win"][-1][1] - m["odo_win"][0][1]
            if by_wheel > 300 and abs(by_odo - by_wheel) / by_wheel > 0.3:
                found["odometer_fault"] = (f"odometer advanced {by_odo:.0f} m in 60 s, wheel speed says "
                                           f"{by_wheel:.0f} m")

        # gyro bias: over a 30 s stretch without sharp turns, the gyro's total rotation must match
        # clean GPS's total heading change. Integrating cancels GPS heading lag; a steady difference
        # divided by the time is the bias.
        yaw = float(imu["yaw_rate_dps"]) if _num(imu.get("yaw_rate_dps")) else 0.0
        gw = m["gyro_win"]
        if ("gyro" not in absent and _num(imu.get("yaw_rate_dps")) and gps_trusted and gps_kmh > 20 and gps_heading_rate is not None
                and abs(gps_heading_rate) < 8.0 and abs(yaw) < 8.0):
            gw.append((st.dt, yaw * st.dt, gps_heading_rate * st.dt))
        else:
            gw.clear()                            # untrusted GPS, slow, or a sharp turn: start over
        if len(gw) >= 30:
            span = sum(x[0] for x in gw)
            bias = (sum(x[1] for x in gw) - sum(x[2] for x in gw)) / max(span, 1.0)
            if abs(bias) > 0.6:
                found["gyro_fault"] = f"gyro turn rate is {bias:+.1f} deg/s off clean GPS heading changes (bias)"
                m["gyro_bad"] = True
            elif abs(bias) < 0.3:
                m["gyro_bad"] = False             # a full clean window: recovered
            gw.popleft()
        if m.get("gyro_bad") and "gyro_fault" not in found and self._flagged(m, "gyro_fault", now):
            found["gyro_fault"] = m["evidence"].get("gyro_fault", "gyro bias")   # held until proven recovered
        # tyre sensor: one value frozen while the others change (stays flagged while it stays frozen)
        psi = msg.get("tyres_psi") if "tyres" not in absent else None
        if not (isinstance(psi, list) and len(psi) == 4):
            psi = None
        if psi is not None and m["tyre_last"] is not None:
            changed = [abs(a - b) > 1e-9 for a, b in zip(psi, m["tyre_last"])]
            m["tyre_changed"].append(sum(changed))
            for i, c in enumerate(changed):
                m["tyre_same"][i] = 0 if c else m["tyre_same"][i] + 1
            for i in range(4):
                stuck_new = m["tyre_same"][i] >= 20 and sum(1 for n in m["tyre_changed"] if n >= 2) >= 15
                stuck_held = self._flagged(m, "tyre_sensor_fault", now) and m["tyre_same"][i] >= 20
                if stuck_new or stuck_held:
                    found["tyre_sensor_fault"] = f"tyre {i + 1} reads exactly {psi[i]} psi while the others vary"
        if psi is not None:
            m["tyre_last"] = list(psi)

        # fuel sender: frozen over several km of driving
        fuel = can.get("fuel_l") if "fuel" not in absent else None
        if _num(fuel) and has_odo:
            if m["fuel_last"] is None or abs(fuel - m["fuel_last"]) > 1e-9:
                m["fuel_last"], m["fuel_odo"] = float(fuel), odo_m
            elif odo_m - m["fuel_odo"] > 3000 or self._flagged(m, "fuel_sensor_fault", now):
                found["fuel_sensor_fault"] = (f"fuel level stuck at {fuel} L over "
                                              f"{(odo_m - m['fuel_odo']) / 1000:.1f} km of driving")

        # rpm sensor: a running engine's speed is never exactly constant while the car moves
        if rpm is not None:
            m["rpm_same"] = m["rpm_same"] + 1 if m["rpm_last"] == rpm else 0
            m["rpm_last"] = rpm
            held = self._flagged(m, "rpm_sensor_fault", now) and m["rpm_same"] > 0   # still frozen
            if (m["rpm_same"] >= 10 and (wheel > 5 or gps_kmh > 5)) or held:
                found["rpm_sensor_fault"] = f"engine speed stuck at exactly {rpm:.0f} rpm while the car moves"

        for k, ev in found.items():
            m["flag_until"][k] = now + HOLD_S
            m["evidence"][k] = ev
        return {k: 1.0 for k in FAULTS if self._flagged(m, k, now) and k in
                ("wheel_sensor_fault", "odometer_fault", "gyro_fault", "tyre_sensor_fault",
                 "fuel_sensor_fault", "rpm_sensor_fault", "imu_accel_fault")}

    @staticmethod
    def _flagged(m, k, now):
        return now < m["flag_until"].get(k, 0.0)

    def exclude_signed(self, st, sensors, now, hold=60.0):
        """Readings that failed their signature are not trusted for a while."""
        m = self._state(st)
        for s in sensors:
            m["sig_excl"][s] = now + hold

    def excluded(self, st, now):
        """Sensor keys whose data must not feed the security checks right now."""
        m = self._state(st)
        out = {FAULTS[k][1] for k, t in m["flag_until"].items() if now < t and FAULTS.get(k, (0, None))[1]}
        out |= {s for s, t in m["sig_excl"].items() if now < t}
        return out

    # ---------------------------------------------------------------- tickets
    def tickets(self, st, signals, now):
        """Open / resolve maintenance tickets from this message's fault signals."""
        m = self._state(st)
        out = []
        for k in signals:
            if k not in FAULTS:
                continue
            t = m["tickets"].get(k)
            if t is None:
                comp, sensor, sev, action = FAULTS[k]
                t = m["tickets"][k] = {"ticket_id": str(uuid.uuid4()), "fault": k, "component": comp,
                                       "severity": sev, "action": action, "opened_at": now, "last_seen": now}
                self.stats["opened"] += 1
                out.append(self._event(st, t, "open", m, now))
            t["last_seen"] = now
        for k, t in list(m["tickets"].items()):
            if now - t["last_seen"] >= TICKET_RESOLVE_S:
                del m["tickets"][k]
                self.stats["resolved"] += 1
                out.append(self._event(st, t, "resolved", m, now))
        return out

    def _event(self, st, t, state, m, now):
        return {"msg_id": str(uuid.uuid4()), "type": "maintenance_ticket", "source": "shadowcheck-detector",
                "ticket_id": t["ticket_id"], "vehicle_id": st.vid, "ts": int(now * 1000), "state": state,
                "fault": t["fault"], "component": t["component"], "severity": t["severity"],
                "action": t["action"], "opened_at": int(t["opened_at"] * 1000),
                "evidence": m["evidence"].get(t["fault"], ""),
                "excluded_from_security_checks": sorted(self.excluded(st, now))}
