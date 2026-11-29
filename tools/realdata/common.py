"""
Shared helpers for the real-data adapters (comma2k19, VAARA / Jammertest 2024, Oligeri et al.).

Every adapter turns a public dataset into ShadowCheck telemetry messages (the same JSON the simulator
sends), one message per second per vehicle, and writes them as JSON Lines. Rules all adapters follow:

  * Nothing is invented. A sensor the dataset does not have is left out of the message and listed in
    the file's sensor profile ("absent"); the detector is told about it server-side (ABSENT_SENSORS),
    never by the message itself.
  * Derived values are labelled. The only derived field is the odometer, which is wheel speed
    integrated over time (that is what a car's odometer is). Its source is written into the profile.
  * Evaluation labels (attack windows, injected attacks) travel in a separate "_truth" key that the
    detector ignores, so the detector never sees them.

Each output file starts with one header line: {"type": "profile", ...} describing the vehicle, the
sensor profile and where every field came from.
"""
import bisect
import json
import lzma
import math
import os

EARTH_R = 6371000.0

# sensor names understood by the detector's ABSENT_SENSORS / Detector(absent=...)
ALL_SENSORS = ("wheel", "odo", "gyro", "accel", "rpm", "fuel", "tyres", "cell", "cn0", "ignition")


def haversine(lat1, lon1, lat2, lon2):
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * EARTH_R * math.asin(math.sqrt(min(1.0, a)))


def bearing(lat1, lon1, lat2, lon2):
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dl = math.radians(lon2 - lon1)
    y = math.sin(dl) * math.cos(p2)
    x = math.cos(p1) * math.sin(p2) - math.sin(p1) * math.cos(p2) * math.cos(dl)
    return (math.degrees(math.atan2(y, x)) + 360.0) % 360.0


def ecef_to_lla(x, y, z):
    """WGS-84 ECEF (m) -> (lat deg, lon deg, alt m)."""
    a, e2 = 6378137.0, 6.69437999014e-3
    b = a * math.sqrt(1 - e2)
    ep2 = (a * a - b * b) / (b * b)
    p = math.hypot(x, y)
    th = math.atan2(z * a, p * b)
    lon = math.atan2(y, x)
    lat = math.atan2(z + ep2 * b * math.sin(th) ** 3, p - e2 * a * math.cos(th) ** 3)
    n = a / math.sqrt(1 - e2 * math.sin(lat) ** 2)
    alt = p / math.cos(lat) - n
    return math.degrees(lat), math.degrees(lon), alt


def open_text(path):
    """Open a text file that may be .xz compressed."""
    if path.endswith(".xz"):
        return lzma.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


class Series:
    """A sorted time series with nearest / interpolated lookup (pure Python, no numpy needed)."""

    def __init__(self, ts, vals):
        pairs = sorted(zip(ts, vals), key=lambda p: p[0])
        self.t = [p[0] for p in pairs]
        self.v = [p[1] for p in pairs]

    def __len__(self):
        return len(self.t)

    def nearest(self, t, max_gap):
        if not self.t:
            return None
        i = bisect.bisect_left(self.t, t)
        best = None
        for j in (i - 1, i):
            if 0 <= j < len(self.t) and abs(self.t[j] - t) <= max_gap:
                if best is None or abs(self.t[j] - t) < abs(self.t[best] - t):
                    best = j
        return None if best is None else self.v[best]

    def mean_between(self, t0, t1):
        """Mean of numeric values with t0 <= t < t1 (None if empty)."""
        i, j = bisect.bisect_left(self.t, t0), bisect.bisect_left(self.t, t1)
        if j <= i:
            return None
        return sum(self.v[i:j]) / (j - i)

    def last_before(self, t, max_age):
        i = bisect.bisect_right(self.t, t) - 1
        if i < 0 or t - self.t[i] > max_age:
            return None
        return self.t[i], self.v[i]


def round_or_none(x, n):
    return None if x is None else round(x, n)


def make_msg(vid, seq, ts_ms, gps, can=None, imu=None, cell=None, net=None, truth=None, route_id=None):
    """Build one telemetry message. Blocks that are None are omitted (absent sensor)."""
    m = {"type": "telemetry", "vehicle_id": vid, "msg_id": f"{vid}-{seq}", "seq": seq, "ts": int(ts_ms),
         "gps": gps}
    if route_id:
        m["route_id"] = route_id
    if can is not None:
        m["can"] = can
    if imu is not None:
        m["imu"] = imu
    if cell is not None:
        m["cell"] = cell
    if net is not None:
        m["net"] = net
    if truth is not None:
        m["_truth"] = truth
    return m


def write_jsonl(path, profile, msgs):
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    n = 0
    with open(path, "w", encoding="utf-8") as f:
        f.write(json.dumps(dict(profile, type="profile")) + "\n")
        for m in msgs:
            f.write(json.dumps(m, separators=(",", ":")) + "\n")
            n += 1
    return n


def read_jsonl(path):
    """-> (profile dict, list of messages)."""
    profile, msgs = None, []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            m = json.loads(line)
            if m.get("type") == "profile":
                profile = m
            else:
                msgs.append(m)
    return profile or {}, msgs


class Odometer:
    """Integrates wheel speed (km/h) over time into an odometer reading (km) - trapezoidal rule."""

    def __init__(self, start_km=10_000.0):
        self.km = start_km
        self.t = None
        self.v = None

    def step(self, t_s, kmh):
        if self.t is not None and 0 < t_s - self.t < 10:
            self.km += (self.v + kmh) / 2.0 * (t_s - self.t) / 3600.0
        self.t, self.v = t_s, kmh
        return round(self.km, 5)


def heading_rate_corr(times, gyro_dps, gps_hdg, gps_kmh, min_kmh=15.0):
    """Correlation between the gyro yaw rate and the GPS heading rate on clean, moving fixes.
    Used once per recording to confirm the gyro axis sign (an installation calibration).
    Returns (corr, n). corr < 0 means the gyro sign is flipped."""
    xs, ys = [], []
    for i in range(1, len(times)):
        if gps_hdg[i] is None or gps_hdg[i - 1] is None or gyro_dps[i] is None:
            continue
        if (gps_kmh[i] or 0) < min_kmh or (gps_kmh[i - 1] or 0) < min_kmh:
            continue
        dt = times[i] - times[i - 1]
        if not 0.5 <= dt <= 2.0:
            continue
        d = ((gps_hdg[i] - gps_hdg[i - 1] + 540.0) % 360.0) - 180.0
        xs.append(gyro_dps[i])
        ys.append(d / dt)
    n = len(xs)
    if n < 10:
        return 0.0, n
    mx, my = sum(xs) / n, sum(ys) / n
    sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    sxx = sum((x - mx) ** 2 for x in xs)
    syy = sum((y - my) ** 2 for y in ys)
    if sxx <= 0 or syy <= 0:
        return 0.0, n
    return sxy / math.sqrt(sxx * syy), n
