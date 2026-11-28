#!/usr/bin/env python3
"""
sentinel_sim.py - Team Sentinel fleet simulator for the Condense pipeline.

Streams telemetry for a simulated fleet on 4 Pune routes into Kafka, injects
GNSS spoofing attacks / sensor faults / data-quality issues (on command or at
random), answers challenge requests coming back from the pipeline, and logs
ground truth locally (never sent to the pipeline) for scoring detection.

Threat model: the attacker controls the GNSS receiver output only (position,
GPS speed/heading, GNSS metadata, GNSS time). CAN bus (wheel speed, rpm,
odometer, fuel), IMU, tyres and the serving cell tower stay truthful.
"""

import argparse
import bisect
import csv
import json
import math
import os
import random
import sys
import threading
import time
import uuid
from collections import deque

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

EARTH_R = 6371000.0
TOWER_SEED = 2026  # fixed so towers.csv is identical on every run

ROUTES_SPEC = {
    "R1": {"name": "Hinjewadi -> Shivajinagar", "kind": "city", "points": [
        (18.5913, 73.7389), (18.5994, 73.7700), (18.5590, 73.8078),
        (18.5530, 73.8250), (18.5308, 73.8475)]},
    "R2": {"name": "Kharadi -> Swargate", "kind": "city", "points": [
        (18.5515, 73.9348), (18.5679, 73.9143), (18.5527, 73.8867),
        (18.5362, 73.8940), (18.5286, 73.8743), (18.5018, 73.8636)]},
    "R3": {"name": "Expressway Kiwale -> Lonavala", "kind": "highway", "points": [
        (18.6633, 73.7090), (18.7250, 73.6600), (18.7600, 73.5600),
        (18.7537, 73.4086)]},
    "R4": {"name": "Hadapsar -> Katraj", "kind": "city", "points": [
        (18.5089, 73.9260), (18.5030, 73.9000), (18.5018, 73.8636),
        (18.4529, 73.8652)]},
}

ATTACK_KINDS = ("drift", "jump", "clock", "freeze")
# adaptive attacker (knows the detector): normal-looking signal, terrain-correct altitude
STEALTH_KINDS = ("stealth_drift", "stealth_lateral", "hop_reset")
FAULT_KINDS = ("gps_dropout", "frozen_gps", "tyre_leak", "fuel_leak")
DQ_KINDS = ("missing_fields", "bad_values", "bad_types", "duplicate")
CHALLENGE_KEYS = ("wheel_speed", "odometer", "tower_neighbors", "imu_burst", "fuel", "tyres")


# ---------------------------------------------------------------- geo helpers

def haversine(lat1, lon1, lat2, lon2):
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = p2 - p1
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * EARTH_R * math.asin(math.sqrt(min(1.0, a)))


def bearing(lat1, lon1, lat2, lon2):
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dl = math.radians(lon2 - lon1)
    x = math.sin(dl) * math.cos(p2)
    y = math.cos(p1) * math.sin(p2) - math.sin(p1) * math.cos(p2) * math.cos(dl)
    return (math.degrees(math.atan2(x, y)) + 360) % 360


def offset(lat, lon, north_m, east_m):
    dlat = north_m / EARTH_R
    dlon = east_m / (EARTH_R * math.cos(math.radians(lat)))
    return lat + math.degrees(dlat), lon + math.degrees(dlon)


class Route:
    def __init__(self, rid, spec):
        self.id = rid
        self.name = spec["name"]
        self.kind = spec["kind"]
        self.pts = spec["points"]
        self.cum = [0.0]
        for i in range(1, len(self.pts)):
            self.cum.append(self.cum[-1] + haversine(*self.pts[i - 1], *self.pts[i]))
        self.length = self.cum[-1]

    def at(self, d):
        """Return (lat, lon, segment_bearing) at distance d along the route."""
        d = max(0.0, min(d, self.length))
        i = min(max(bisect.bisect_left(self.cum, d), 1), len(self.cum) - 1)
        seg = self.cum[i] - self.cum[i - 1]
        f = (d - self.cum[i - 1]) / seg if seg > 0 else 0.0
        (la1, lo1), (la2, lo2) = self.pts[i - 1], self.pts[i]
        return la1 + (la2 - la1) * f, lo1 + (lo2 - lo1) * f, bearing(la1, lo1, la2, lo2)


def build_towers(routes):
    """Synthetic cell towers placed along each route (MCC 404 / MNC 22)."""
    rng = random.Random(TOWER_SEED)
    towers = []
    cid = 10001
    for r in routes.values():
        spacing = 1200 if r.kind == "city" else 3000
        lac = 1000 + int(r.id[1:])
        d = 0.0
        while d <= r.length:
            la, lo, b = r.at(d)
            perp = math.radians(b + 90 * rng.choice([-1, 1]))
            dist = rng.uniform(80, 350)
            tla, tlo = offset(la, lo, dist * math.cos(perp), dist * math.sin(perp))
            towers.append({"tower_id": f"404-22-{lac}-{cid}", "lat": round(tla, 6),
                           "lon": round(tlo, 6), "range_m": int(spacing * 1.5)})
            cid += 1
            d += spacing
    return towers


def write_towers(towers, path):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["tower_id", "lat", "lon", "range_m"])
        w.writeheader()
        w.writerows(towers)


def load_towers_csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        return [{"tower_id": r["tower_id"], "lat": float(r["lat"]), "lon": float(r["lon"]),
                 "range_m": int(float(r["range_m"]))} for r in csv.DictReader(f)]


class Dem:
    """Terrain elevation grid (data/world/elevation.json), bilinear interpolation."""

    def __init__(self, d):
        self.lat0, self.lon0, self.step = d["lat0"], d["lon0"], d["step"]
        self.rows, self.cols, self.z = d["rows"], d["cols"], d["z"]

    def at(self, lat, lon):
        fi, fj = (lat - self.lat0) / self.step, (lon - self.lon0) / self.step
        if not (0 <= fi < self.rows - 1 and 0 <= fj < self.cols - 1):
            return None
        i, j = int(fi), int(fj)
        di, dj, c, z = fi - i, fj - j, self.cols, self.z
        if any(v is None for v in (z[i * c + j], z[i * c + j + 1], z[(i + 1) * c + j], z[(i + 1) * c + j + 1])):
            return None
        a = z[i * c + j] * (1 - dj) + z[i * c + j + 1] * dj
        b = z[(i + 1) * c + j] * (1 - dj) + z[(i + 1) * c + j + 1] * dj
        return a * (1 - di) + b * di


def load_world(world_dir):
    """Real routes / elevation / towers from tools/fetch_world.py, if present."""
    routes_spec, dem, towers = ROUTES_SPEC, None, None
    if world_dir and os.path.exists(os.path.join(world_dir, "routes.json")):
        with open(os.path.join(world_dir, "routes.json")) as f:
            raw = json.load(f)
        routes_spec = {rid: {"name": r["name"], "kind": r["kind"],
                             "points": [tuple(p) for p in r["points"]]} for rid, r in raw.items()}
    if world_dir and os.path.exists(os.path.join(world_dir, "elevation.json")):
        with open(os.path.join(world_dir, "elevation.json")) as f:
            dem = Dem(json.load(f))
    if world_dir and os.path.exists(os.path.join(world_dir, "towers.csv")):
        towers = load_towers_csv(os.path.join(world_dir, "towers.csv"))
    return routes_spec, dem, towers


def nearest_towers(towers, lat, lon, k=1):
    ranked = sorted(((haversine(lat, lon, t["lat"], t["lon"]), t) for t in towers),
                    key=lambda x: x[0])
    return ranked[:k]


# ---------------------------------------------------------------- ground truth

class GroundTruth:
    """Local-only log of injected events. Never sent to Kafka."""

    def __init__(self, path):
        self.f = open(path, "a", encoding="utf-8")
        self.lock = threading.Lock()

    def log(self, **kw):
        kw["wall_ts"] = int(time.time() * 1000)
        with self.lock:
            self.f.write(json.dumps(kw) + "\n")
            self.f.flush()

    def close(self):
        self.f.close()


# ---------------------------------------------------------------- vehicle

class Vehicle:
    def __init__(self, vid, route, towers, rng, dem=None):
        self.id = vid
        self.route = route
        self.towers = towers
        self.dem = dem
        self.rng = rng
        self.d = rng.uniform(0, route.length)
        self.dir = rng.choice([1, -1])
        self.v = 0.0                      # true speed, m/s
        self.target = 0.0
        self.next_change = 0.0
        self.odometer = rng.uniform(5000, 80000)
        self.fuel = rng.uniform(15, 45)
        base = rng.uniform(31, 37)
        self.cold_psi = [base + rng.uniform(-0.6, 0.6) for _ in range(4)]
        self.heat = 0.0
        self.leak = [0.0] * 4
        self.clock_offset_ms = rng.uniform(-40, 40)
        self.sats = rng.randint(9, 13)
        self.hdop = rng.uniform(0.7, 1.2)
        self.cn0 = rng.uniform(38, 43)
        self.osnma_capable = rng.random() < 0.4   # Galileo OSNMA-capable receiver
        self.seq = 0
        self.lat, self.lon, self.heading = route.at(self.d)
        if self.dir == -1:
            self.heading = (self.heading + 180) % 360
        self.prev_heading = self.heading
        self.accel = 0.0
        self.yaw = 0.0
        self.imu_hist = deque(maxlen=10)
        self.prev_clean = None            # last reported (noise-free) GNSS fix
        self.last_gps_heading = self.heading
        self.last_gps_speed = 0.0
        self.event = None                 # at most one active injected event
        self.odo_scale = 1.0              # wheel/odometer calibration (new or worn tyres: 0.97-1.03)
        self.multipath = False            # urban-canyon GPS degradation enabled for this car
        self.mp_until = 0.0               # end of the current multipath episode
        self.mp = None

    # -- physics ------------------------------------------------------------
    def step(self, dt, now):
        r = self.route
        hwy = r.kind == "highway"

        if now >= self.next_change:
            if not hwy and self.rng.random() < 0.25:
                self.target = 0.0                         # traffic stop
                self.next_change = now + self.rng.uniform(8, 25)
            else:
                kmh = self.rng.uniform(85, 120) if hwy else self.rng.uniform(20, 50)
                self.target = kmh / 3.6
                self.next_change = now + self.rng.uniform(20, 60)

        remaining = (r.length - self.d) if self.dir == 1 else self.d
        if remaining < self.v * self.v / 4.0 + 10:       # brake before route end
            self.target = 0.0
            self.next_change = max(self.next_change, now + 5)

        dv = max(-2.5 * dt, min(1.5 * dt, self.target - self.v))
        self.v = max(0.0, self.v + dv)
        self.accel = dv / dt
        self.d = max(0.0, min(r.length, self.d + self.dir * self.v * dt))

        remaining = (r.length - self.d) if self.dir == 1 else self.d
        if remaining <= 10 and self.v < 0.3:              # turn around at the end
            self.dir = -self.dir
            self.next_change = now + self.rng.uniform(5, 15)

        la, lo, b = r.at(self.d)
        hdg = b if self.dir == 1 else (b + 180) % 360
        dh = ((hdg - self.prev_heading + 540) % 360) - 180
        self.yaw = dh / dt                                # IMU sees every rotation, incl. turnarounds
        self.prev_heading = hdg
        self.heading = hdg
        self.lat, self.lon = la, lo

        dist_km = self.v * dt / 1000.0
        self.odometer += dist_km * self.odo_scale
        self.fuel = max(0.0, self.fuel - dist_km * (0.065 if hwy else 0.085) - 0.8 / 3600 * dt)
        if self.event and self.event["kind"] == "fuel_leak":
            self.fuel = max(0.0, self.fuel - 0.02 * dt)          # ~1.2 L/min: leak or siphoning

        heat_target = 0.12 * (self.v * 3.6 / 120.0) ** 2  # ~12% rise at sustained 120 km/h
        self.heat += (heat_target - self.heat) * dt / 600.0
        if self.event and self.event["kind"] == "tyre_leak":
            self.leak[self.event["tyre"]] += 0.04 * dt

        # satellites rise and set: the tracked count changes about once every 25 s, not every 2 s
        if self.rng.random() < 0.04 * dt:
            self.sats = max(6, min(16, self.sats + self.rng.choice([-1, 1])))
        self.hdop = max(0.6, min(2.0, self.hdop + self.rng.gauss(0, 0.03)))
        self.cn0 = max(34.0, min(46.0, self.cn0 + self.rng.gauss(0, 0.3)))

        self.imu_hist.append({"t": int(now * 1000),
                              "accel_long_ms2": round(self.accel + self.rng.gauss(0, 0.05), 3),
                              "yaw_rate_dps": round(self.yaw + self.rng.gauss(0, 0.05), 3)})

    # -- telemetry ----------------------------------------------------------
    def build(self, now):
        self.seq += 1
        ev = self.event
        clean_lat, clean_lon = self.lat, self.lon
        cn0, sats, hdop = self.cn0, self.sats, self.hdop
        ts_ms = int(now * 1000 + self.clock_offset_ms)
        gps_valid = True
        true_alt = self.dem.at(self.lat, self.lon) if self.dem else None
        rep_alt = true_alt            # a naive spoofer keeps the receiver's real altitude

        if ev and ev["category"] == "attack":
            el = now - ev["start"]
            k = ev["kind"]
            if k == "jump":
                clean_lat, clean_lon = offset(self.lat, self.lon, ev["n"], ev["e"])
            elif k == "drift":
                dist = ev["rate"] * el
                clean_lat, clean_lon = offset(self.lat, self.lon,
                                              dist * math.cos(ev["dir"]), dist * math.sin(ev["dir"]))
            elif k == "regional":
                dist = ev["rate"] * el
                clean_lat, clean_lon = offset(ev["fake_lat"], ev["fake_lon"],
                                              dist * math.cos(ev["dir"]), dist * math.sin(ev["dir"]))
                rep_alt = ev.get("alt")   # one transmitter: every victim gets the spoofer's altitude
            elif k == "clock":
                ts_ms += int(ev["skew_ms"] + ev["rate"] * el * 1000)
            elif k == "freeze":
                clean_lat, clean_lon = ev["lat"], ev["lon"]       # spoofer pins the car in place
            elif k == "jam":
                gps_valid = False                    # jammed: no fix, exactly like a dead receiver
            elif k == "stealth_drift":
                # slide the fake position along the SAME road: stays on the map, heading consistent
                la, lo, _ = self.route.at(self.d + self.dir * ev["rate"] * el)
                clean_lat, clean_lon = la, lo
            elif k == "stealth_lateral":
                # push sideways relative to the car's own heading, slowly
                dist = ev["rate"] * el
                b = math.radians(self.heading + 90)
                clean_lat, clean_lon = offset(self.lat, self.lon, dist * math.cos(b), dist * math.sin(b))
            elif k == "hop_reset":
                # slow drift plus a small hop every few tens of seconds (tries to reset history)
                dist = ev["rate"] * el + int(el // ev["hop_every"]) * ev["hop_m"]
                clean_lat, clean_lon = offset(self.lat, self.lon, dist * math.cos(ev["dir"]), dist * math.sin(ev["dir"]))
            if k in STEALTH_KINDS and self.dem is not None:
                rep_alt = self.dem.at(clean_lat, clean_lon)   # attacker looks up terrain
            if k in ("jump", "drift", "regional", "freeze"):
                cn0 = self.rng.gauss(50.5, 0.4)   # spoofers: strong, unnaturally uniform signal
                sats = ev["sats"]
                hdop = 0.6
        elif ev and ev["category"] == "fault":
            if ev["kind"] == "gps_dropout":
                gps_valid = False
            elif ev["kind"] == "frozen_gps":
                clean_lat, clean_lon = ev["lat"], ev["lon"]

        if gps_valid:
            if self.prev_clean:
                plat, plon, pt = self.prev_clean
                gdist = haversine(plat, plon, clean_lat, clean_lon)
                gps_speed = gdist / max(1e-3, now - pt) * 3.6
                if gps_speed > 300:                       # receivers report Doppler speed, not teleports
                    gps_speed = self.last_gps_speed
                if gdist > 0.5:
                    self.last_gps_heading = bearing(plat, plon, clean_lat, clean_lon)
            else:
                gps_speed = self.v * 3.6
            self.prev_clean = (clean_lat, clean_lon, now)
            self.last_gps_speed = gps_speed
            sigma, glitch, spd_noise = 2.0, 0.0, 0.18      # Doppler speed ~0.05 m/s (receiver spec)
            if self.multipath and not (ev and ev["category"] == "attack"):
                if now >= self.mp_until and self.rng.random() < 0.004:      # enter an urban canyon
                    self.mp_until = now + self.rng.uniform(20, 60)
                    self.mp = {"sigma": self.rng.uniform(6, 15), "hdop": self.rng.uniform(1.5, 3.0),
                               "sats": self.rng.randint(3, 5), "cn0": self.rng.uniform(4, 8)}
                if now < self.mp_until:
                    sigma = self.mp["sigma"]
                    spd_noise = 1.8
                    hdop = hdop + self.mp["hdop"]
                    sats = max(4, sats - self.mp["sats"])
                    cn0 = cn0 - self.mp["cn0"] + self.rng.gauss(0, 2.0)
                    if self.rng.random() < 0.12:                              # reflected-signal glitch
                        glitch = self.rng.uniform(40, 100)
            nlat, nlon = offset(clean_lat, clean_lon, self.rng.gauss(0, sigma), self.rng.gauss(0, sigma))
            if glitch:
                gb = self.rng.uniform(0, 2 * math.pi)
                nlat, nlon = offset(nlat, nlon, glitch * math.cos(gb), glitch * math.sin(gb))
            if not self.osnma_capable:
                osnma = "not_supported"
            elif ev and ev["category"] == "attack":
                osnma = "not_authenticated"
            elif self.multipath and now < self.mp_until and self.rng.random() < 0.3:
                osnma = "not_authenticated"                # Galileo satellites blocked in the canyon
            else:
                osnma = "authenticated"
            gps = {"lat": round(nlat, 7), "lon": round(nlon, 7), "osnma": osnma,
                   "speed_kmh": round(max(0.0, gps_speed + self.rng.gauss(0, spd_noise)), 2),
                   "heading_deg": round(self.last_gps_heading, 1),
                   "sats": sats, "hdop": round(hdop, 2), "cn0_dbhz": round(cn0, 1), "fix": True,
                   "alt_m": round(rep_alt + 1.5 + self.rng.gauss(0, 3.0), 1) if rep_alt is not None else None}
        else:
            self.prev_clean = None
            gps = {"lat": None, "lon": None, "speed_kmh": None, "heading_deg": None,
                   "sats": 0, "hdop": None, "cn0_dbhz": None, "fix": False, "alt_m": None,
                   "osnma": "not_supported" if not self.osnma_capable else "not_authenticated"}

        wheel = self.v * 3.6 * self.odo_scale          # wheel-rotation based: shares the tyre error
        dist_t, tower = nearest_towers(self.towers, self.lat, self.lon, 1)[0]  # true position
        msg = {
            "msg_id": str(uuid.uuid4()),
            "type": "telemetry",
            "vehicle_id": self.id,
            "route_id": self.route.id,
            "seq": self.seq,
            "ts": ts_ms,
            "gps": gps,
            "can": {"wheel_speed_kmh": round(max(0.0, wheel + self.rng.gauss(0, 0.2)) if wheel > 0 else 0.0, 2),
                    "rpm": int(800 + 25 * wheel + self.rng.gauss(0, 15)),
                    "ignition": True,
                    "odometer_km": round(self.odometer, 3),
                    "fuel_l": round(self.fuel + self.rng.gauss(0, 0.03), 3)},
            "imu": dict(self.imu_hist[-1]) if self.imu_hist else {"accel_long_ms2": 0.0, "yaw_rate_dps": 0.0},
            "tyres_psi": [round(c * (1 + self.heat) - l + self.rng.gauss(0, 0.05), 2)
                          for c, l in zip(self.cold_psi, self.leak)],
            "cell": {"tower_id": tower["tower_id"], "rssi_dbm": self._rssi(dist_t)},
        }
        msg["imu"].pop("t", None)

        out = [msg]
        if ev and ev["category"] == "dq" and self.rng.random() < 0.6:
            k = ev["kind"]
            if k == "missing_fields":
                victim = self.rng.choice(["can", "imu", "cell", "gps.lat", "ts"])
                if "." in victim:
                    a, b = victim.split(".")
                    msg[a].pop(b, None)
                else:
                    msg.pop(victim, None)
            elif k == "bad_values":
                if gps_valid:
                    msg["gps"]["lat"] = 999.0
                msg["can"]["wheel_speed_kmh"] = -12.0
                msg["tyres_psi"][0] = 250.0
            elif k == "bad_types":
                msg["ts"] = str(msg["ts"])
                msg["can"]["rpm"] = "NaN"
            elif k == "duplicate":
                out.append(json.loads(json.dumps(msg)))  # same msg_id, resent
        return out

    def _rssi(self, dist_m):
        return round(-55 - 25 * math.log10(max(dist_m, 50) / 50) + self.rng.gauss(0, 2), 1)

    # -- challenge response ---------------------------------------------------
    def respond(self, ch, now):
        req = ch.get("request") or []
        data = {}
        if "wheel_speed" in req:
            data["wheel_speed_kmh"] = round(self.v * 3.6 * self.odo_scale, 2)
        if "odometer" in req:
            data["odometer_km"] = round(self.odometer, 3)
        if "fuel" in req:
            data["fuel_l"] = round(self.fuel, 3)
        if "tyres" in req:
            data["tyres_psi"] = [round(c * (1 + self.heat) - l, 2) for c, l in zip(self.cold_psi, self.leak)]
        if "imu_burst" in req:
            data["imu_burst"] = list(self.imu_hist)
        if "tower_neighbors" in req:
            data["tower_neighbors"] = [{"tower_id": t["tower_id"], "rssi_dbm": self._rssi(d)}
                                       for d, t in nearest_towers(self.towers, self.lat, self.lon, 3)]
        return {"msg_id": str(uuid.uuid4()), "type": "challenge_response",
                "challenge_id": ch.get("challenge_id"), "vehicle_id": self.id,
                "ts": int(now * 1000 + self.clock_offset_ms), "data": data}


# ---------------------------------------------------------------- fleet

class Fleet:
    def __init__(self, args, gt):
        self.rng = random.Random(args.seed)
        routes_spec, self.dem, towers = load_world(getattr(args, "world", None))
        self.real_world = routes_spec is not ROUTES_SPEC
        self.routes = {rid: Route(rid, s) for rid, s in routes_spec.items()}
        self.towers = towers if towers else build_towers(self.routes)
        self.vehicles = {}
        n = 1
        for r in self.routes.values():
            for _ in range(args.per_route):
                vid = f"V{n:02d}"
                self.vehicles[vid] = Vehicle(vid, r, self.towers, random.Random(self.rng.random()), self.dem)
                odo_err = getattr(args, "odo_error", 0.0) or 0.0
                if odo_err:
                    self.vehicles[vid].odo_scale = 1.0 + self.rng.uniform(-odo_err, odo_err)
                if getattr(args, "multipath", False) and r.kind == "city":
                    self.vehicles[vid].multipath = True
                n += 1
        self.gt = gt
        self.lock = threading.RLock()
        self.pending = []                 # (due_time, vehicle_id, challenge)
        self.auto = args.auto_rate > 0
        self.auto_rate = args.auto_rate if args.auto_rate > 0 else 0.002
        self.region_seq = 0

    def _activate(self, v, ev, source):
        v.event = ev
        self.gt.log(event="start", vehicle_id=v.id, category=ev["category"], kind=ev["kind"],
                    label=ev["label"], scope=ev["scope"], group=ev.get("group"), source=source)

    def start_attack(self, v, kind, now, duration=None, source="manual", rate=None):
        if v.event:
            return f"{v.id} already has active event '{v.event['kind']}'"
        ev = {"category": "attack", "kind": kind, "label": "suspected_attack", "scope": "single",
              "start": now, "end": now + duration if duration else None,
              "sats": self.rng.randint(10, 14)}
        if kind == "jump":
            dist, ang = self.rng.uniform(2000, 8000), self.rng.uniform(0, 2 * math.pi)
            ev["n"], ev["e"] = dist * math.cos(ang), dist * math.sin(ang)
        elif kind == "drift":
            ev["rate"], ev["dir"] = self.rng.uniform(0.5, 2.0), self.rng.uniform(0, 2 * math.pi)
        elif kind == "clock":
            ev["skew_ms"] = self.rng.choice([-1, 1]) * self.rng.uniform(3000, 30000)
            ev["rate"] = self.rng.uniform(0.0, 0.05)
        elif kind == "freeze":
            ev["lat"], ev["lon"] = v.lat, v.lon
        elif kind in STEALTH_KINDS:
            ev["rate"] = rate if rate is not None else self.rng.uniform(0.2, 1.0)
            ev["dir"] = self.rng.uniform(0, 2 * math.pi)
            ev["hop_every"], ev["hop_m"] = 30.0, 45.0
        else:
            return f"unknown attack '{kind}' (use {', '.join(ATTACK_KINDS + STEALTH_KINDS)})"
        self._activate(v, ev, source)
        return f"{v.id}: attack {kind} started"

    def start_regional(self, center, radius, now, duration=None, source="manual"):
        self.region_seq += 1
        gid = f"REG{self.region_seq}"
        ang = self.rng.uniform(0, 2 * math.pi)
        fake_lat, fake_lon = offset(center.lat, center.lon, 1500 * math.cos(ang), 1500 * math.sin(ang))
        rate, direction, sats = self.rng.uniform(0, 3), self.rng.uniform(0, 2 * math.pi), self.rng.randint(10, 14)
        spoof_alt = self.dem.at(center.lat, center.lon) if self.dem else None
        hit = []
        for v in self.vehicles.values():
            if v.event is None and haversine(center.lat, center.lon, v.lat, v.lon) <= radius:
                ev = {"category": "attack", "kind": "regional", "label": "suspected_attack",
                      "scope": "regional", "group": gid, "start": now,
                      "end": now + duration if duration else None, "fake_lat": fake_lat,
                      "fake_lon": fake_lon, "rate": rate, "dir": direction, "sats": sats,
                      "alt": spoof_alt}
                self._activate(v, ev, source)
                hit.append(v.id)
        return f"{gid}: regional spoof on {', '.join(hit) if hit else 'no free vehicles in range'}"

    def start_jam(self, center, radius, now, duration=None, source="manual"):
        """A jammer: every free car within radius loses its GPS fix at once (receivers are fine)."""
        self.region_seq += 1
        gid = f"JAM{self.region_seq}"
        hit = []
        for v in self.vehicles.values():
            if v.event is None and haversine(center.lat, center.lon, v.lat, v.lon) <= radius:
                ev = {"category": "attack", "kind": "jam", "label": "suspected_jamming", "scope": "regional",
                      "group": gid, "start": now, "end": now + duration if duration else None}
                self._activate(v, ev, source)
                hit.append(v.id)
        return f"{gid}: jamming {', '.join(hit) if hit else 'no free vehicles in range'}"

    def start_pair(self, fault_car, attack_car, now, source="manual"):
        """Demo: two cars freeze at the same moment. One receiver is broken (normal signal),
        the other is held by a spoofer (spoofer-strength signal). Same symptom, different cause."""
        if fault_car is attack_car:
            return "pair needs two different vehicles"
        busy = [v.id for v in (fault_car, attack_car) if v.event]
        if busy:
            return f"busy: {', '.join(busy)} already has an active event"
        a = self.start_fault(fault_car, "frozen_gps", now, source=source)
        b = self.start_attack(attack_car, "freeze", now, source=source)
        return f"pair: {a}; {b}"

    def start_fault(self, v, kind, now, duration=None, source="manual"):
        if v.event:
            return f"{v.id} already has active event '{v.event['kind']}'"
        if kind not in FAULT_KINDS:
            return f"unknown fault '{kind}' (use {', '.join(FAULT_KINDS)})"
        ev = {"category": "fault", "kind": kind, "label": "sensor_fault", "scope": "single",
              "start": now, "end": now + duration if duration else None}
        if kind == "frozen_gps":
            ev["lat"], ev["lon"] = v.lat, v.lon
        elif kind == "tyre_leak":
            ev["tyre"] = self.rng.randrange(4)
        self._activate(v, ev, source)
        return f"{v.id}: fault {kind} started"

    def start_dq(self, v, kind, now, duration=None, source="manual"):
        if v.event:
            return f"{v.id} already has active event '{v.event['kind']}'"
        kind = kind or self.rng.choice(DQ_KINDS)
        if kind not in DQ_KINDS:
            return f"unknown dq kind '{kind}' (use {', '.join(DQ_KINDS)})"
        ev = {"category": "dq", "kind": kind, "label": "data_quality", "scope": "single",
              "start": now, "end": now + duration if duration else None}
        self._activate(v, ev, source)
        return f"{v.id}: data-quality issue {kind} started"

    def clear(self, v, source="manual"):
        ev = v.event
        if not ev:
            return f"{v.id}: nothing active"
        if ev["kind"] == "tyre_leak":
            v.leak = [0.0] * 4            # driver refilled; new reading becomes the baseline
        v.event = None
        self.gt.log(event="end", vehicle_id=v.id, category=ev["category"], kind=ev["kind"],
                    label=ev["label"], scope=ev["scope"], group=ev.get("group"), source=source)
        return f"{v.id}: cleared {ev['kind']}"

    def maybe_auto(self, v, now):
        if v.event:
            if v.event.get("end") and now >= v.event["end"]:
                self.clear(v, source="auto")
            return
        if not self.auto or self.rng.random() >= self.auto_rate:
            return
        r = self.rng.random()
        u = self.rng.uniform
        if r < 0.15:
            self.start_attack(v, "drift", now, u(90, 240), "auto")
        elif r < 0.25:
            self.start_attack(v, "jump", now, u(60, 150), "auto")
        elif r < 0.35:
            self.start_attack(v, "clock", now, u(60, 120), "auto")
        elif r < 0.45:
            self.start_regional(v, 2500, now, u(60, 150), "auto")
        elif r < 0.80:
            kind = self.rng.choice(FAULT_KINDS)
            self.start_fault(v, kind, now, u(120, 240) if kind == "tyre_leak" else u(30, 120), "auto")
        else:
            self.start_dq(v, None, now, u(10, 30), "auto")

    def queue_challenge(self, ch, now):
        vid = ch.get("vehicle_id")
        if vid not in self.vehicles:
            return
        if self.rng.random() < 0.03:      # occasional lost response (radio dropout)
            self.gt.log(event="challenge_dropped", vehicle_id=vid, challenge_id=ch.get("challenge_id"))
            return
        self.pending.append((now + self.rng.uniform(0.3, 1.5), vid, ch))

    def tick(self, dt, now, sink):
        out = []
        with self.lock:
            for v in self.vehicles.values():
                self.maybe_auto(v, now)
                v.step(dt, now)
                out.extend(v.build(now))
            due = [p for p in self.pending if p[0] <= now]
            self.pending = [p for p in self.pending if p[0] > now]
            for _, vid, ch in due:
                out.append(self.vehicles[vid].respond(ch, now))
        for m in out:
            sink.send(m)

    def active_summary(self):
        act = [f"{v.id}:{v.event['kind']}" for v in self.vehicles.values() if v.event]
        return ", ".join(act) if act else "none"


# ---------------------------------------------------------------- sinks

def kafka_conf():
    proto = os.getenv("KAFKA_SECURITY_PROTOCOL", "SASL_PLAINTEXT").upper()
    if proto == "NONE":
        proto = "PLAINTEXT"
    servers = os.getenv("KAFKA_BOOTSTRAP_SERVERS")
    if not servers:
        sys.exit("KAFKA_BOOTSTRAP_SERVERS is not set (use .env or --dry-run)")
    conf = {"bootstrap.servers": servers, "security.protocol": proto, "client.id": "sentinel-sim"}
    if proto.startswith("SASL"):
        conf["sasl.mechanism"] = os.getenv("KAFKA_SASL_MECHANISM", "SCRAM-SHA-512")
        conf["sasl.username"] = os.getenv("KAFKA_USERNAME", "")
        conf["sasl.password"] = os.getenv("KAFKA_PASSWORD", "")
    if proto.endswith("SSL") and os.getenv("KAFKA_CA_FILE"):
        conf["ssl.ca.location"] = os.getenv("KAFKA_CA_FILE")
    return conf


class KafkaSink:
    def __init__(self, conf, topic):
        from confluent_kafka import Producer
        self.p = Producer({**conf, "linger.ms": 50})
        self.topic = topic
        self.sent = 0
        self.errors = 0

    def _cb(self, err, _msg):
        if err:
            self.errors += 1
            if self.errors <= 5 or self.errors % 100 == 0:
                print(f"[kafka] delivery error #{self.errors}: {err}", file=sys.stderr)

    def send(self, m):
        from confluent_kafka import KafkaException
        key = str(m.get("vehicle_id", "")).encode()
        val = json.dumps(m).encode()
        try:
            try:
                self.p.produce(self.topic, key=key, value=val, callback=self._cb)
            except BufferError:
                self.p.poll(0.5)
                self.p.produce(self.topic, key=key, value=val, callback=self._cb)
        except KafkaException as exc:
            err = exc.args[0] if exc.args else exc
            if "AUTHORIZATION" in str(err):
                sys.exit(f"\n[kafka] not allowed to write to topic '{self.topic}'.\n"
                         f"  - check TELEMETRY_TOPIC in .env matches a topic that exists in the Kafka panel\n"
                         f"  - check your user has WRITE permission on it (shared clusters often require a name prefix)")
            raise
        self.sent += 1
        self.p.poll(0)

    def close(self):
        self.p.flush(10)


class StdoutSink:
    def __init__(self, watch):
        self.watch = set(w.strip() for w in watch if w.strip())
        self.sent = 0
        self.errors = 0

    def send(self, m):
        self.sent += 1
        if m.get("type") != "telemetry" or "*" in self.watch or m.get("vehicle_id") in self.watch:
            print(json.dumps(m), flush=True)

    def close(self):
        pass


# ---------------------------------------------------------------- threads

def challenge_consumer(conf, topic, group, fleet, stop):
    from confluent_kafka import Consumer
    c = Consumer({**conf, "group.id": group, "auto.offset.reset": "latest",
                  "enable.auto.commit": True})
    c.subscribe([topic])
    print(f"[sim] listening for challenges on '{topic}'", file=sys.stderr)
    while not stop.is_set():
        msg = c.poll(0.5)
        if msg is None:
            continue
        if msg.error():
            if "AUTHORIZATION" in str(msg.error()):
                print(f"[kafka] not allowed to read '{topic}' as group '{group}' - check CHALLENGE_TOPIC "
                      f"and CONSUMER_GROUP in .env (shared clusters often require a name prefix). "
                      f"Challenge listener stopped; telemetry keeps flowing.", file=sys.stderr)
                break
            print(f"[kafka] consumer error: {msg.error()}", file=sys.stderr)
            continue
        try:
            ch = json.loads(msg.value())
        except (ValueError, TypeError):
            continue
        if isinstance(ch, dict) and ch.get("type") == "challenge":
            with fleet.lock:
                fleet.queue_challenge(ch, time.time())
    c.close()


# Commands accepted from CONTROL_TOPIC. quit/exit/help are deliberately absent: a Kafka message
# must never be able to stop the fleet.
CONTROL_ALLOWED = {"list", "attack", "regional", "fault", "dq", "clear", "challenge", "auto", "pair", "jam"}
CONTROL_MAX_LEN = 200


def control_line(raw):
    """Turn a control-topic message into a command line, or None if it is not an allowed command.

    Accepts plain text ("attack V07 drift"), a JSON string ("\"attack V07 drift\"") or a JSON
    object with a "command" field, because test tools often wrap text in JSON.
    """
    if raw is None:
        return None
    text = raw.decode("utf-8", "replace").strip() if isinstance(raw, bytes) else str(raw).strip()
    if text[:1] in ('"', "{"):
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = None
        if isinstance(parsed, str):
            text = parsed.strip()
        elif isinstance(parsed, dict) and isinstance(parsed.get("command"), str):
            text = parsed["command"].strip()
    if not text or len(text) > CONTROL_MAX_LEN or "\n" in text:
        return None
    if text.split()[0].lower() not in CONTROL_ALLOWED:
        return None
    return text


def control_consumer(conf, topic, group, fleet, stop):
    """Remote version of the terminal: reads commands from CONTROL_TOPIC inside a container."""
    from confluent_kafka import Consumer
    c = Consumer({**conf, "group.id": group, "auto.offset.reset": "latest",
                  "enable.auto.commit": True})
    c.subscribe([topic])
    print(f"[control] listening for commands on '{topic}' as group '{group}'", file=sys.stderr, flush=True)
    try:
        while not stop.is_set():
            msg = c.poll(0.5)
            if msg is None:
                continue
            if msg.error():
                if "AUTHORIZATION" in str(msg.error()):
                    print(f"[kafka] not allowed to read '{topic}' as group '{group}' - check CONTROL_TOPIC "
                          f"and CONTROL_GROUP. Control listener stopped; telemetry keeps flowing.",
                          file=sys.stderr, flush=True)
                    break
                print(f"[kafka] control consumer error: {msg.error()}", file=sys.stderr, flush=True)
                continue
            line = control_line(msg.value())
            if line is None:
                shown = (msg.value() or b"")[:80]
                print(f"[control] rejected: {shown!r}", file=sys.stderr, flush=True)
                continue
            try:
                out = handle_command(fleet, line, stop)
            except Exception as exc:  # a bad command must never stop the simulator
                out = f"error: {exc}"
            print(f"[control] {line} -> {out}", file=sys.stderr, flush=True)
    finally:
        c.close()


HELP = """commands:
  list
  attack <VID> drift|jump|clock|freeze|stealth_drift|stealth_lateral|hop_reset
  regional <VID> [radius_m]          spoof every free car within radius of <VID> (default 2500)
  fault <VID> gps_dropout|frozen_gps|tyre_leak|fuel_leak
  pair <VID_A> <VID_B>               A: frozen GPS (broken receiver), B: freeze attack, same moment
  jam <VID> [radius_m]               jammer: every free car within radius loses GPS (default 2500)
  dq <VID> [missing_fields|bad_values|bad_types|duplicate]
  clear <VID>|all
  challenge <VID> wheel_speed,odometer,tower_neighbors,imu_burst,fuel,tyres   (local test)
  auto on|off
  help | quit"""


def handle_command(fleet, line, stop):
    parts = line.strip().split()
    if not parts:
        return ""
    cmd, args = parts[0].lower(), parts[1:]
    now = time.time()
    with fleet.lock:
        if cmd in ("help", "?"):
            return HELP
        if cmd in ("quit", "exit"):
            stop.set()
            return "stopping..."
        if cmd == "list":
            rows = [f"{v.id} {v.route.id} {v.v * 3.6:6.1f} km/h  {v.event['kind'] if v.event else '-'}"
                    for v in fleet.vehicles.values()]
            return "\n".join(rows)
        if cmd == "auto" and args:
            fleet.auto = args[0].lower() == "on"
            return f"auto events {'on' if fleet.auto else 'off'} (rate {fleet.auto_rate})"
        if cmd == "clear" and args:
            if args[0].lower() == "all":
                return "\n".join(fleet.clear(v) for v in fleet.vehicles.values() if v.event) or "nothing active"
            v = fleet.vehicles.get(args[0].upper())
            return fleet.clear(v) if v else f"unknown vehicle {args[0]}"
        if not args:
            return "missing vehicle id - type 'help'"
        v = fleet.vehicles.get(args[0].upper())
        if not v:
            return f"unknown vehicle {args[0]}"
        if cmd == "attack" and len(args) > 1:
            return fleet.start_attack(v, args[1].lower(), now)
        if cmd == "pair":
            if len(args) < 2:
                return "usage: pair <VID_A> <VID_B>"
            w = fleet.vehicles.get(args[1].upper())
            return fleet.start_pair(v, w, now) if w else f"unknown vehicle {args[1]}"
        if cmd == "jam":
            radius = float(args[1]) if len(args) > 1 else 2500.0
            return fleet.start_jam(v, max(100.0, min(radius, 10000.0)), now)
        if cmd == "regional":
            radius = float(args[1]) if len(args) > 1 else 2500.0
            return fleet.start_regional(v, radius, now)
        if cmd == "fault" and len(args) > 1:
            return fleet.start_fault(v, args[1].lower(), now)
        if cmd == "dq":
            return fleet.start_dq(v, args[1].lower() if len(args) > 1 else None, now)
        if cmd == "challenge":
            req = args[1].split(",") if len(args) > 1 else list(CHALLENGE_KEYS)
            fleet.queue_challenge({"type": "challenge", "challenge_id": f"local-{uuid.uuid4().hex[:8]}",
                                   "vehicle_id": v.id, "request": req}, now)
            return f"{v.id}: local challenge queued ({','.join(req)})"
    return "unknown command - type 'help'"


def command_loop(fleet, stop):
    while not stop.is_set():
        line = sys.stdin.readline()
        if not line:
            return
        try:
            out = handle_command(fleet, line, stop)
        except Exception as exc:  # keep the simulator alive on a bad command
            out = f"error: {exc}"
        if out:
            print(out, file=sys.stderr, flush=True)


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description="Team Sentinel fleet simulator")
    ap.add_argument("--per-route", type=int, default=6, help="vehicles per route (4 routes)")
    ap.add_argument("--hz", type=float, default=1.0, help="telemetry rate per vehicle")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--auto-rate", type=float, default=0.0,
                    help="per-vehicle per-tick chance of a random event, e.g. 0.002 (0 = manual only)")
    ap.add_argument("--dry-run", action="store_true", help="print to stdout instead of Kafka")
    ap.add_argument("--watch", default="V01", help="dry-run: vehicle ids to print (comma list or *)")
    ap.add_argument("--towers-out", default="towers.csv")
    ap.add_argument("--odo-error", type=float, default=0.0,
                    help="per-car odometer/wheel scale error, e.g. 0.03 = up to 3%% (new/worn tyres)")
    ap.add_argument("--multipath", action="store_true", help="urban-canyon GPS degradation on city routes")
    ap.add_argument("--world", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "world"),
                    help="folder from tools/fetch_world.py (real routes, elevation, towers); built-in routes if missing")
    ap.add_argument("--gt-out", default="ground_truth.jsonl")
    ap.add_argument("--duration", type=float, default=0, help="stop after N seconds (0 = run forever)")
    args = ap.parse_args()

    gt = GroundTruth(args.gt_out)
    fleet = Fleet(args, gt)
    write_towers(fleet.towers, args.towers_out)
    stop = threading.Event()

    if args.dry_run:
        sink = StdoutSink(args.watch.split(","))
    else:
        conf = kafka_conf()
        t_topic = os.getenv("TELEMETRY_TOPIC", "shadowcheck-telemetry")
        c_topic = os.getenv("CHALLENGE_TOPIC", "shadowcheck-challenges")
        c_group = os.getenv("CONSUMER_GROUP", "shadowcheck-sim")
        print(f"[sim] kafka user='{conf.get('sasl.username', '')}' telemetry='{t_topic}' "
              f"challenges='{c_topic}' group='{c_group}'", file=sys.stderr, flush=True)
        sink = KafkaSink(conf, t_topic)
        threading.Thread(target=challenge_consumer, daemon=True,
                         args=(conf, c_topic, c_group, fleet, stop)).start()
        ctl_topic = os.getenv("CONTROL_TOPIC", "").strip()
        if ctl_topic:
            ctl_group = os.getenv("CONTROL_GROUP", "").strip() or f"{c_group}-control"
            threading.Thread(target=control_consumer, daemon=True,
                             args=(conf, ctl_topic, ctl_group, fleet, stop)).start()

    threading.Thread(target=command_loop, args=(fleet, stop), daemon=True).start()
    print(f"[sim] world: {'REAL roads' if fleet.real_world else 'built-in straight routes'}"
          f"{', terrain elevation' if fleet.dem else ''}", file=sys.stderr, flush=True)
    print(f"[sim] {len(fleet.vehicles)} vehicles on {len(fleet.routes)} routes, "
          f"{len(fleet.towers)} towers -> {args.towers_out}; "
          f"{'DRY RUN' if args.dry_run else 'kafka'}; type 'help'", file=sys.stderr, flush=True)

    dt = 1.0 / args.hz
    started = time.time()
    next_t = started
    last_status = started
    try:
        while not stop.is_set():
            now = time.time()
            fleet.tick(dt, now, sink)
            if now - last_status >= 10:
                print(f"[sim] sent={sink.sent} errors={sink.errors} active={fleet.active_summary()}",
                      file=sys.stderr, flush=True)
                last_status = now
            if args.duration and now - started >= args.duration:
                break
            next_t += dt
            time.sleep(max(0.0, next_t - time.time()))
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        sink.close()
        gt.close()
        print("[sim] stopped", file=sys.stderr)


if __name__ == "__main__":
    main()
