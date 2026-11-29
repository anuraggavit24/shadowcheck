"""
Signed sensor readings (SecOC-style).

Each sensor (wheel speed, odometer, rpm, fuel level, tyres) MACs its reading with its own key and
a freshness counter: key = HMAC(fleet secret, "<vehicle>:<sensor>"), MAC = HMAC(key,
"<vehicle>|<sensor>|<counter>|<value>") truncated to 64 bits, like AUTOSAR SecOC. The server
recomputes every MAC:
  - a reading changed after signing fails its MAC      -> tampered
  - an old message replayed keeps an old counter        -> replayed
  - a message without signatures while signing is on    -> data-quality problem

Limits: a valid MAC proves the reading left that sensor unchanged, not that the sensor measured
the truth. In real cars the keys must live in secure hardware (HSM / SHE); in this simulation
they are derived from SENSOR_KEY_SECRET, which the simulator and the detector both hold.
"""
import hashlib
import hmac
import json

SIGNED_SENSORS = ("wheel", "odo", "rpm", "fuel", "tyres")


def sensor_value(msg, sensor):
    can = msg.get("can") if isinstance(msg.get("can"), dict) else {}
    return {"wheel": can.get("wheel_speed_kmh"), "odo": can.get("odometer_km"), "rpm": can.get("rpm"),
            "fuel": can.get("fuel_l"), "tyres": msg.get("tyres_psi")}[sensor]


class SensorAuth:
    def __init__(self, secret):
        self.master = secret.encode() if secret else None
        self.keys = {}
        self.stats = {"verified": 0, "tampered": 0, "replayed": 0, "missing": 0}

    @property
    def enabled(self):
        return self.master is not None

    def _key(self, vid, sensor):
        k = self.keys.get((vid, sensor))
        if k is None:
            k = self.keys[(vid, sensor)] = hmac.new(self.master, f"{vid}:{sensor}".encode(),
                                                    hashlib.sha256).digest()
            if len(self.keys) > 50_000:
                self.keys.clear()
        return k

    def mac(self, vid, sensor, ctr, value):
        body = f"{vid}|{sensor}|{ctr}|{json.dumps(value, separators=(',', ':'))}".encode()
        return hmac.new(self._key(vid, sensor), body, hashlib.sha256).hexdigest()[:16]

    def verify(self, st, msg):
        """-> ("off" | "missing" | "ok" | "bad", set_of_bad_sensors, replayed)"""
        if not self.enabled:
            return "off", set(), False
        sig = msg.get("sig")
        if not isinstance(sig, dict) or not isinstance(sig.get("m"), dict):
            self.stats["missing"] += 1
            return "missing", set(SIGNED_SENSORS), False
        ctr = sig.get("c")
        if not isinstance(ctr, int) or isinstance(ctr, bool):
            self.stats["missing"] += 1
            return "missing", set(SIGNED_SENSORS), False
        last = getattr(st, "sig_ctr", None)
        replayed = last is not None and ctr <= last
        bad = set()
        for s in SIGNED_SENSORS:
            got = sig["m"].get(s)
            if not isinstance(got, str) or not hmac.compare_digest(got, self.mac(st.vid, s, ctr, sensor_value(msg, s))):
                bad.add(s)
        if replayed:
            self.stats["replayed"] += 1
            return "bad", set(SIGNED_SENSORS), True
        if bad:
            self.stats["tampered"] += 1
            return "bad", bad, False
        st.sig_ctr = ctr
        self.stats["verified"] += 1
        return "ok", set(), False
