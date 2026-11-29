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
import hashlib
import hmac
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
FAULT_KINDS = ("gps_dropout", "frozen_gps", "tyre_leak", "fuel_leak",
               "wheel_sensor_dead", "odometer_stuck", "gyro_bias", "tyre_sensor_stuck",
               "fuel_sensor_stuck", "rpm_stuck")
SIGNED_SENSORS = ("wheel", "odo", "rpm", "fuel", "tyres")
TAMPER_SENSORS = SIGNED_SENSORS
# Sensor / telemetry ATTACKS for red-team runs. Unlike "tamper" (changed after signing, MAC fails), these
# are forged at the source - a compromised ECU, a CAN injector before the security module, or a
# compromised telematics unit - so every signature is VALID. Only physical consistency can catch them.
SENSOR_ATTACKS = (
    "wheel_frozen", "wheel_up", "wheel_down", "wheel_random", "wheel_replay", "wheel_bias",
    "odo_frozen", "odo_up", "odo_down", "odo_rollback", "odo_replay",
    "fuel_frozen", "fuel_up", "fuel_down", "fuel_replay", "fuel_slow",
    "tyre_frozen", "tyre_up", "tyre_down", "tyre_all_down", "tyre_slow",
    "imu_yaw_fake", "imu_frozen", "imu_replay", "imu_accel_fake",
    "rpm_random", "rpm_frozen", "rpm_zero_moving", "ignition_off",
    "cell_forge", "rssi_forge", "cell_replay",
    "gps_speed_fake", "gps_heading_fake", "gps_alt_fake", "gps_cn0_fake", "gps_sats_fake",
    "gps_hdop_mask", "gps_replay",
    "coordinated", "coordinated_full")
REPLAY_LAG_S = 60

# ---------------------------------------------------------------- radio model
# Every tower has its own transmit power (derived from its id, so the detector computes the
# same value without a data-file change). Received signal = path loss + slow shadow fading
# (correlated over ~10 s) + fast noise. The car switches cell like LTE event A3: a neighbour
# must beat the serving cell by HO_HYST_DB for HO_TTT_S seconds.
PL_P0_DBM, PL_N10, PL_D0_M = -55.0, 25.0, 50.0
SHADOW_SIGMA_DB, SHADOW_TAU_S, FAST_SIGMA_DB = 3.0, 10.0, 1.0
HO_HYST_DB, HO_TTT_S = 3.0, 2.0
HO_DROP_DBM = -105.0         # serving cell this weak: switch to the best one immediately


def tower_power_db(tower_id):
    return int(hashlib.md5(tower_id.encode()).hexdigest()[:8], 16) % 13 - 6


def mean_rssi(dist_m, power_db):
    return PL_P0_DBM + power_db - PL_N10 * math.log10(max(dist_m, PL_D0_M) / PL_D0_M)


def sensor_value(msg, sensor):
    can = msg.get("can") if isinstance(msg.get("can"), dict) else {}
    return {"wheel": can.get("wheel_speed_kmh"), "odo": can.get("odometer_km"), "rpm": can.get("rpm"),
            "fuel": can.get("fuel_l"), "tyres": msg.get("tyres_psi")}[sensor]


def sensor_mac(master, vid, sensor, ctr, value):
    """SecOC-style: per-sensor key, MAC over the value and a freshness counter, truncated to 64 bits."""
    key = hmac.new(master, f"{vid}:{sensor}".encode(), hashlib.sha256).digest()
    body = f"{vid}|{sensor}|{ctr}|{json.dumps(value, separators=(',', ':'))}".encode()
    return hmac.new(key, body, hashlib.sha256).hexdigest()[:16]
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
        self.serving = None               # serving cell id
        self.rssi = {}                    # tower_id -> current received signal (dBm)
        self.shadow = {}                  # tower_id -> slow fading state (dB)
        self.ho_cand, self.ho_since = None, 0.0
        self.trip = None                  # judge-planned trip (start/end/spoof point)
        self.sign_key = None              # fleet master secret for sensor MACs (None = unsigned)
        self.lat, self.lon, self.heading = route.at(self.d)
        if self.dir == -1:
            self.heading = (self.heading + 180) % 360
        self.prev_heading = self.heading
        self.accel = 0.0
        self.yaw = 0.0
        self.imu_hist = deque(maxlen=10)
        self.hist = deque(maxlen=180)       # honest readings, for replay attacks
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
        if self.trip is not None:                        # judge trip: the end point is the destination
            remaining = max(0.0, (self.trip["end_d"] - self.d) * self.dir)
            if remaining <= 5.0:
                self.trip["arrived"] = True
        if remaining < self.v * self.v / 4.0 + 10 or (self.trip and self.trip.get("arrived")):
            self.target = 0.0
            self.next_change = max(self.next_change, now + 5)

        if getattr(self, "refill_pending", False):     # driver pulls over to refill the tyre
            self.target = 0.0
            self.next_change = max(self.next_change, now + 30)
        dv = max(-2.5 * dt, min(1.5 * dt, self.target - self.v))
        self.v = max(0.0, self.v + dv)
        self.accel = dv / dt
        self.d = max(0.0, min(r.length, self.d + self.dir * self.v * dt))

        remaining = (r.length - self.d) if self.dir == 1 else self.d
        if remaining <= 10 and self.v < 0.3 and self.trip is None:   # turn around at the end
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
        elif getattr(self, "refill_pending", False) and self.v < 0.5:
            self.leak = [0.0] * 4                          # refilled while stopped
            self.refill_pending = False

        self._radio_step(dt, now)

        # satellites rise and set: the tracked count changes about once every 25 s, not every 2 s
        if self.rng.random() < 0.04 * dt:
            self.sats = max(6, min(16, self.sats + self.rng.choice([-1, 1])))
        self.hdop = max(0.6, min(2.0, self.hdop + self.rng.gauss(0, 0.03)))
        self.cn0 = max(34.0, min(46.0, self.cn0 + self.rng.gauss(0, 0.3)))

        self.imu_hist.append({"t": int(now * 1000),
                              "accel_long_ms2": round(self.accel + self.rng.gauss(0, 0.05), 3),
                              "yaw_rate_dps": round(self.yaw + self.rng.gauss(0, 0.05), 3)})

    def _radio_step(self, dt, now):
        a = math.exp(-dt / SHADOW_TAU_S)
        b = math.sqrt(1 - a * a) * SHADOW_SIGMA_DB
        near = nearest_towers(self.towers, self.lat, self.lon, 5)
        rssi = {}
        for d, t in near:
            tid = t["tower_id"]
            p = t.setdefault("power_db", tower_power_db(tid))
            sh = self.shadow.get(tid)
            sh = self.rng.gauss(0, SHADOW_SIGMA_DB) if sh is None else a * sh + b * self.rng.gauss(0, 1)
            self.shadow[tid] = sh
            rssi[tid] = mean_rssi(d, p) + sh + self.rng.gauss(0, FAST_SIGMA_DB)
        self.shadow = {k: v for k, v in self.shadow.items() if k in rssi}
        self.rssi = rssi
        best = max(rssi, key=rssi.get)
        if self.serving not in rssi:              # lost the serving cell: reselect at once
            self.serving, self.ho_cand = best, None
            return
        if rssi[self.serving] < HO_DROP_DBM and best != self.serving:   # signal too weak (LTE A2): move now
            self.serving, self.ho_cand = best, None
            return
        if best != self.serving and rssi[best] > rssi[self.serving] + HO_HYST_DB:
            if self.ho_cand == best:
                if now - self.ho_since >= HO_TTT_S:
                    self.serving, self.ho_cand = best, None
            else:
                self.ho_cand, self.ho_since = best, now
        else:
            self.ho_cand = None

    def _sensor_faults(self, msg, ev):
        k = ev["kind"]
        can = msg["can"]
        if k == "wheel_sensor_dead":
            can["wheel_speed_kmh"] = 0.0
        elif k == "odometer_stuck":
            can["odometer_km"] = ev.setdefault("odo", can["odometer_km"])
        elif k == "gyro_bias":
            msg["imu"]["yaw_rate_dps"] = round(msg["imu"]["yaw_rate_dps"] + ev["bias"], 3)
        elif k == "tyre_sensor_stuck":
            msg["tyres_psi"][ev["tyre"]] = ev.setdefault("psi", msg["tyres_psi"][ev["tyre"]])
        elif k == "fuel_sensor_stuck":
            can["fuel_l"] = ev.setdefault("fuel", can["fuel_l"])
        elif k == "rpm_stuck":
            can["rpm"] = ev.setdefault("rpm", can["rpm"])

    def _sign(self, msg):
        if not self.sign_key:
            return
        self.sig_ctr = getattr(self, "sig_ctr", 0) + 1
        msg["sig"] = {"c": self.sig_ctr,
                      "m": {s: sensor_mac(self.sign_key, self.id, s, self.sig_ctr, sensor_value(msg, s))
                            for s in SIGNED_SENSORS}}

    def _forged_cell(self, lat, lon):
        """What a compromised telematics unit would report to look like it is at (lat, lon): the public
        tower list plus the path-loss model, no fading."""
        near = nearest_towers(self.towers, lat, lon, 4)
        rows = [(t["tower_id"], mean_rssi(d, t.setdefault("power_db", tower_power_db(t["tower_id"]))))
                for d, t in near]
        return rows

    def _sensor_attack(self, msg, ev, now):
        k = ev["kind"]
        el = now - ev["start"]
        can, gps = msg["can"], msg["gps"]
        lag = self.hist[-REPLAY_LAG_S] if len(self.hist) > REPLAY_LAG_S else None
        first = ev.setdefault("first", {"wheel": can["wheel_speed_kmh"], "odo": can["odometer_km"],
                                        "fuel": can["fuel_l"], "rpm": can["rpm"], "imu": dict(msg["imu"]),
                                        "tyres": list(msg["tyres_psi"])})
        tyre = ev.setdefault("tyre", self.rng.randrange(4))
        if k == "wheel_frozen":
            can["wheel_speed_kmh"] = first["wheel"]
        elif k == "wheel_up":
            can["wheel_speed_kmh"] = round(can["wheel_speed_kmh"] * 1.25, 2)
        elif k == "wheel_down":
            can["wheel_speed_kmh"] = round(can["wheel_speed_kmh"] * 0.75, 2)
        elif k == "wheel_random":
            can["wheel_speed_kmh"] = round(self.rng.uniform(0, 120), 2)
        elif k == "wheel_replay" and lag:
            can["wheel_speed_kmh"] = lag["wheel"]
        elif k == "wheel_bias":
            can["wheel_speed_kmh"] = round(can["wheel_speed_kmh"] * (1 + min(0.3, 0.002 * el)), 2)
        elif k == "odo_frozen":
            can["odometer_km"] = first["odo"]
        elif k in ("odo_up", "odo_down"):
            f = 1.5 if k == "odo_up" else 0.6
            can["odometer_km"] = round(first["odo"] + (can["odometer_km"] - first["odo"]) * f, 3)
        elif k == "odo_rollback":
            can["odometer_km"] = round(can["odometer_km"] - 5.0, 3)
        elif k == "odo_replay" and lag:
            can["odometer_km"] = lag["odo"]
        elif k == "fuel_frozen":
            can["fuel_l"] = first["fuel"]
        elif k == "fuel_up":
            can["fuel_l"] = round(can["fuel_l"] + 8.0, 3)
        elif k == "fuel_down":
            can["fuel_l"] = round(max(0.0, can["fuel_l"] - 8.0), 3)
        elif k == "fuel_replay" and lag:
            can["fuel_l"] = lag["fuel"]
        elif k == "fuel_slow":
            can["fuel_l"] = round(can["fuel_l"] + 0.003 * el, 3)        # fuel creeping UP while driving
        elif k == "tyre_frozen":
            msg["tyres_psi"][tyre] = first["tyres"][tyre]
        elif k == "tyre_up":
            msg["tyres_psi"][tyre] = round(msg["tyres_psi"][tyre] + 6.0, 2)
        elif k == "tyre_down":
            msg["tyres_psi"][tyre] = round(msg["tyres_psi"][tyre] - 7.0, 2)
        elif k == "tyre_all_down":
            msg["tyres_psi"] = [round(x - 6.0, 2) for x in msg["tyres_psi"]]
        elif k == "tyre_slow":
            msg["tyres_psi"][tyre] = round(msg["tyres_psi"][tyre] - min(10.0, 0.02 * el), 2)
        elif k == "imu_yaw_fake":
            msg["imu"]["yaw_rate_dps"] = round(msg["imu"]["yaw_rate_dps"] + 8.0 * math.sin(el / 10.0), 3)
        elif k == "imu_frozen":
            msg["imu"] = dict(first["imu"])
        elif k == "imu_replay" and lag:
            msg["imu"] = dict(lag["imu"])
        elif k == "imu_accel_fake":
            msg["imu"]["accel_long_ms2"] = round(msg["imu"]["accel_long_ms2"] + 3.0, 3)
        elif k == "rpm_random":
            can["rpm"] = int(self.rng.uniform(800, 6000))
        elif k == "rpm_frozen":
            can["rpm"] = first["rpm"]
        elif k == "rpm_zero_moving":
            can["rpm"] = 0
        elif k == "ignition_off":
            can["ignition"] = False
            can["rpm"] = 0
        elif k == "cell_forge":
            far = max(self.towers, key=lambda t: haversine(self.lat, self.lon, t["lat"], t["lon"]))
            msg["cell"] = {"tower_id": far["tower_id"], "rssi_dbm": -70.0}
        elif k == "rssi_forge":
            msg["cell"]["rssi_dbm"] = round(msg["cell"]["rssi_dbm"] + 15.0, 1)
            for n in msg["cell"].get("neighbors", []):
                n["rssi_dbm"] = round(n["rssi_dbm"] + 15.0, 1)
        elif k == "cell_replay" and len(self.hist) > 120:
            msg["cell"] = json.loads(json.dumps(self.hist[-120]["cell"]))
        elif k == "gps_speed_fake" and gps.get("speed_kmh") is not None:
            gps["speed_kmh"] = round(gps["speed_kmh"] * 1.6, 2)
        elif k == "gps_heading_fake" and gps.get("heading_deg") is not None:
            gps["heading_deg"] = round((gps["heading_deg"] + 90.0) % 360, 1)
        elif k == "gps_alt_fake" and gps.get("alt_m") is not None:
            gps["alt_m"] = round(gps["alt_m"] + 250.0, 1)
        elif k in ("coordinated", "coordinated_full") and gps.get("lat") is not None:
            # make wheels, odometer and yaw tell the same story as the fake GPS track
            prev = ev.get("prev_fake")
            if prev is not None:
                dt = max(1e-3, now - prev[2])
                dist = haversine(prev[0], prev[1], gps["lat"], gps["lon"])
                ev["odo"] = ev.get("odo", first["odo"]) + dist / 1000.0
                can["wheel_speed_kmh"] = round(dist / dt * 3.6, 2)
                hdg = bearing(prev[0], prev[1], gps["lat"], gps["lon"]) if dist > 0.5 else ev.get("hdg", 0.0)
                d_h = (hdg - ev.get("hdg", hdg) + 540) % 360 - 180
                msg["imu"]["yaw_rate_dps"] = round(d_h / dt, 3)
                ev["hdg"] = hdg
            can["odometer_km"] = round(ev.get("odo", first["odo"]), 3)
            ev["prev_fake"] = (gps["lat"], gps["lon"], now)
            if k == "coordinated_full":
                rows = self._forged_cell(gps["lat"], gps["lon"])
                msg["cell"] = {"tower_id": rows[0][0], "rssi_dbm": round(rows[0][1], 1)}
                if self.seq % 5 == 0:
                    msg["cell"]["neighbors"] = [{"tower_id": t, "rssi_dbm": round(r, 1)} for t, r in rows[1:4]]
                gps["osnma"] = "authenticated" if self.osnma_capable else "not_supported"

    @staticmethod
    def _tamper(msg, sensor):
        """Change a reading AFTER it was signed (what an attacker without the key can do)."""
        can = msg["can"]
        if sensor == "fuel":
            can["fuel_l"] = round(can["fuel_l"] + 4.0, 3)
        elif sensor == "odo":
            can["odometer_km"] = round(can["odometer_km"] + 0.5, 3)
        elif sensor == "rpm":
            can["rpm"] = can["rpm"] + 500
        elif sensor == "wheel":
            can["wheel_speed_kmh"] = round(can["wheel_speed_kmh"] + 20.0, 2)
        elif sensor == "tyres":
            msg["tyres_psi"][0] = round(msg["tyres_psi"][0] + 5.0, 2)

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
        elif ev and ev["category"] == "sattack":
            el = now - ev["start"]
            k = ev["kind"]
            if k in ("coordinated", "coordinated_full", "gps_hdop_mask"):
                # slow sideways push (like stealth_lateral); the CAN / IMU side is forged to match below
                dist = ev["rate"] * el
                b = math.radians(self.heading + 90)
                clean_lat, clean_lon = offset(self.lat, self.lon, dist * math.cos(b), dist * math.sin(b))
                if self.dem is not None:
                    rep_alt = self.dem.at(clean_lat, clean_lon)
                if k == "gps_hdop_mask":                 # claim an urban canyon to switch checks off
                    hdop, sats, cn0 = 4.5, 5, cn0 - 7.0
            elif k == "gps_replay" and len(self.hist) > 120:
                old = self.hist[-120]
                if old.get("lat") is not None:
                    clean_lat, clean_lon = old["lat"], old["lon"]
            elif k == "gps_cn0_fake":
                cn0, sats, hdop = self.rng.gauss(52.0, 0.2), 16, 0.5
            elif k == "gps_sats_fake":
                sats = 22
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
            elif ev and ev["category"] == "sattack" and ev["kind"] in ("coordinated", "gps_hdop_mask", "gps_replay"):
                osnma = "not_authenticated"                # an RF spoofer cannot forge Galileo's signatures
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
        if self.serving is None:
            self._radio_step(1.0, now)
        cell = {"tower_id": self.serving, "rssi_dbm": round(self.rssi[self.serving], 1)}
        if self.seq % 5 == 0:                          # periodic measurement report
            cell["neighbors"] = [{"tower_id": t, "rssi_dbm": round(r, 1)}
                                 for t, r in sorted(self.rssi.items(), key=lambda x: -x[1])
                                 if t != self.serving][:3]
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
            "cell": cell,
        }
        msg["imu"].pop("t", None)
        self.hist.append({"wheel": msg["can"]["wheel_speed_kmh"], "odo": msg["can"]["odometer_km"],
                          "fuel": msg["can"]["fuel_l"], "rpm": msg["can"]["rpm"], "imu": dict(msg["imu"]),
                          "tyres": list(msg["tyres_psi"]), "cell": json.loads(json.dumps(msg["cell"])),
                          "lat": self.lat, "lon": self.lon, "t": now})
        if ev and ev["category"] == "fault":
            self._sensor_faults(msg, ev)               # physical faults happen before signing
        if ev and ev["category"] == "sattack":
            self._sensor_attack(msg, ev, now)          # forged at the source: signatures stay valid
        # what the car's own sensors just said (a forged source answers challenges the same way)
        self.last_sent = {"wheel": msg["can"]["wheel_speed_kmh"], "odo": msg["can"]["odometer_km"],
                          "fuel": msg["can"]["fuel_l"], "tyres": list(msg["tyres_psi"]), "imu": dict(msg["imu"])}
        self._sign(msg)
        if ev and ev["category"] == "tamper":
            self._tamper(msg, ev["sensor"])            # tampering happens after signing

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
        ev = self.event
        ls = getattr(self, "last_sent", None)
        if ls:
            # the answer is read from the same sensors as the telemetry (so a faulty or forged sensor
            # answers the same way); only tampering in transit (after signing) leaves it honest
            for key, field in (("wheel_speed", "wheel_speed_kmh"), ("odometer", "odometer_km"), ("fuel", "fuel_l")):
                if key in req:
                    data[field] = ls[{"wheel_speed": "wheel", "odometer": "odo", "fuel": "fuel"}[key]]
            if "tyres" in req:
                data["tyres_psi"] = list(ls["tyres"])
            if "imu_burst" in req and ev and ev["kind"].startswith(("imu_", "coordinated")):
                data["imu_burst"] = [dict(ls["imu"]) for _ in range(5)]
        if ev and ev["category"] == "sattack" and ev["kind"] == "coordinated_full" and ev.get("prev_fake"):
            # compromised telematics unit: answers the challenge from the FAKE position as well
            fl, fo, _ = ev["prev_fake"]
            if "tower_neighbors" in req:
                data["tower_neighbors"] = [{"tower_id": t, "rssi_dbm": round(r, 1)}
                                           for t, r in self._forged_cell(fl, fo)]
            if "odometer" in req:
                data["odometer_km"] = round(ev.get("odo", self.odometer), 3)
            req = [r for r in req if r not in ("tower_neighbors",)]
        if "tower_neighbors" in req:
            data["tower_neighbors"] = [{"tower_id": t, "rssi_dbm": round(r, 1)}
                                       for t, r in sorted(self.rssi.items(), key=lambda x: -x[1])[:3]]
        out = {"msg_id": str(uuid.uuid4()), "type": "challenge_response",
               "challenge_id": ch.get("challenge_id"), "vehicle_id": self.id,
               "ts": int(now * 1000 + self.clock_offset_ms), "data": data}
        if self.sign_key:
            # authenticated answer: MAC over the challenge id (the nonce) and the canonical data
            out["sig"] = sensor_mac(self.sign_key, self.id, "challenge", str(ch.get("challenge_id")),
                                    json.dumps(data, sort_keys=True, separators=(",", ":")))
        return out


# ---------------------------------------------------------------- fleet

class Fleet:
    def __init__(self, args, gt):
        self.rng = random.Random(args.seed)
        routes_spec, self.dem, towers = load_world(getattr(args, "world", None))
        self.real_world = routes_spec is not ROUTES_SPEC
        self.routes = {rid: Route(rid, s) for rid, s in routes_spec.items()}
        self.towers = towers if towers else build_towers(self.routes)
        secret = getattr(args, "sensor_key", None) or os.getenv("SENSOR_KEY_SECRET", "")
        self.sign_key = secret.encode() if secret else None
        self.vehicles = {}
        n = 1
        for r in self.routes.values():
            for _ in range(args.per_route):
                vid = f"V{n:02d}"
                self.vehicles[vid] = Vehicle(vid, r, self.towers, random.Random(self.rng.random()), self.dem)
                self.vehicles[vid].sign_key = self.sign_key
                odo_err = getattr(args, "odo_error", 0.0) or 0.0
                if odo_err:
                    self.vehicles[vid].odo_scale = 1.0 + self.rng.uniform(-odo_err, odo_err)
                if getattr(args, "multipath", False) and r.kind == "city":
                    self.vehicles[vid].multipath = True
                n += 1
        self.gt = gt
        self.lock = threading.RLock()
        self.pending = []                 # (due_time, vehicle_id, challenge)
        self.outbox = []                  # extra messages for the telemetry topic (audit requests)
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

    def start_tamper(self, v, sensor, now, duration=None, source="manual"):
        if v.event:
            return f"{v.id} already has active event '{v.event['kind']}'"
        if sensor not in TAMPER_SENSORS:
            return f"unknown sensor '{sensor}' (use {', '.join(TAMPER_SENSORS)})"
        ev = {"category": "tamper", "kind": "tamper", "label": "suspected_attack", "scope": "single",
              "start": now, "end": now + duration if duration else None, "sensor": sensor}
        self._activate(v, ev, source)
        return f"{v.id}: tampering with its {sensor} readings (after signing)"

    def start_sensor_attack(self, v, kind, now, duration=None, source="manual", rate=None):
        if v.event:
            return f"{v.id} already has active event '{v.event['kind']}'"
        if kind not in SENSOR_ATTACKS:
            return f"unknown sensor attack '{kind}' (use {', '.join(SENSOR_ATTACKS)})"
        ev = {"category": "sattack", "kind": kind, "label": "suspected_attack", "scope": "single",
              "start": now, "end": now + duration if duration else None,
              "rate": rate if rate is not None else 0.5}
        self._activate(v, ev, source)
        return f"{v.id}: sensor attack {kind} started (forged at the source, signatures valid)"

    def start_trip(self, route_id, start_pct, end_pct, spoof_pct, kind, now, source="manual"):
        """A judge-planned trip: a dedicated car (V25) drives route_id from start% to end%, and the
        attack 'kind' starts when it passes spoof%."""
        r = self.routes.get(route_id)
        if r is None:
            return f"unknown route '{route_id}' (use {', '.join(sorted(self.routes))})"
        if kind not in ATTACK_KINDS + STEALTH_KINDS + ("none",):
            return f"unknown attack '{kind}'"
        pcts = [max(0.0, min(100.0, float(x))) for x in (start_pct, end_pct, spoof_pct)]
        if abs(pcts[1] - pcts[0]) < 5:
            return "trip too short: start and end must be at least 5% of the route apart"
        lo, hi = sorted(pcts[:2])
        if kind != "none" and not lo <= pcts[2] <= hi:
            return "the spoof point must lie between start and end"
        old = self.vehicles.get("V25")
        v = Vehicle("V25", r, self.towers, random.Random(self.rng.random()), self.dem)
        v.sign_key = self.sign_key
        v.odo_scale = 1.0
        v.d = r.length * pcts[0] / 100.0
        v.dir = 1 if pcts[1] > pcts[0] else -1
        la, lo_, b = r.at(v.d)
        v.lat, v.lon = la, lo_
        v.heading = v.prev_heading = b if v.dir == 1 else (b + 180) % 360
        if old is not None:
            v.seq = old.seq + 1000            # keep the counter moving forward across trips
        v.trip = {"route": route_id, "start_pct": pcts[0], "end_pct": pcts[1], "spoof_pct": pcts[2],
                  "end_d": r.length * pcts[1] / 100.0, "spoof_d": r.length * pcts[2] / 100.0,
                  "kind": kind, "fired_at": None, "arrived": False, "started": now}
        self.vehicles["V25"] = v
        return (f"V25: trip on {route_id} from {pcts[0]:.0f}% to {pcts[1]:.0f}%"
                + (f", {kind} spoof at {pcts[2]:.0f}%" if kind != "none" else ", no attack"))

    def request_audit(self, v, now):
        self.outbox.append({"msg_id": str(uuid.uuid4()), "type": "audit_request", "vehicle_id": v.id,
                            "ts": int(now * 1000)})
        return f"{v.id}: trip audit requested"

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
        elif kind in ("tyre_leak", "tyre_sensor_stuck"):
            ev["tyre"] = self.rng.randrange(4)
        elif kind == "gyro_bias":
            ev["bias"] = self.rng.choice([-1, 1]) * self.rng.uniform(1.2, 2.0)   # deg/s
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
            v.refill_pending = True       # the driver refills at the next stop (never while driving)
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
                if v.trip is None:
                    self.maybe_auto(v, now)
                v.step(dt, now)
                t = v.trip
                if t and t["fired_at"] is None and t["kind"] != "none" and (v.d - t["spoof_d"]) * v.dir >= 0:
                    t["fired_at"] = now
                    self.start_attack(v, t["kind"], now, source="judge_trip")
                out.extend(v.build(now))
                if t:
                    # demo only: the true position, so the dashboard can show what the detector never sees
                    out.append({"msg_id": str(uuid.uuid4()), "type": "ground_truth", "vehicle_id": v.id,
                                "ts": int(now * 1000), "lat": round(v.lat, 7), "lon": round(v.lon, 7),
                                "spoofing": bool(v.event and v.event["category"] == "attack"),
                                "trip": {k: t[k] for k in ("route", "start_pct", "end_pct", "spoof_pct", "kind")},
                                "arrived": t["arrived"]})
            out.extend(self.outbox)
            self.outbox = []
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
CONTROL_ALLOWED = {"list", "attack", "regional", "fault", "dq", "clear", "challenge", "auto", "pair", "jam",
                   "tamper", "audit", "trip", "sattack"}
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
  fault <VID> wheel_sensor_dead|odometer_stuck|gyro_bias|tyre_sensor_stuck|fuel_sensor_stuck|rpm_stuck
  tamper <VID> wheel|odo|rpm|fuel|tyres   change a signed reading after signing
  sattack <VID> <kind> [rate]             forge readings AT THE SOURCE (valid signatures), e.g.
                                          wheel_up, odo_rollback, fuel_slow, tyre_down, imu_yaw_fake,
                                          rpm_zero_moving, cell_forge, gps_replay, coordinated[_full]
  audit <VID>                        ask the detector for a trip audit of this car
  trip <route> <start%> <end%> <spoof%> <attack|none>   judge car V25 drives a planned trip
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
        if cmd == "trip":
            if len(args) < 5:
                return "usage: trip <route> <start%> <end%> <spoof%> <attack|none>"
            try:
                return fleet.start_trip(args[0].upper(), args[1], args[2], args[3], args[4].lower(), now)
            except ValueError:
                return "usage: trip <route> <start%> <end%> <spoof%> <attack|none>"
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
        if cmd == "tamper":
            sensor = args[1].lower() if len(args) > 1 else "fuel"
            return fleet.start_tamper(v, sensor, now)
        if cmd == "audit":
            return fleet.request_audit(v, now)
        if cmd == "sattack":
            if len(args) < 2:
                return f"usage: sattack <VID> <{'|'.join(SENSOR_ATTACKS)}> [rate m/s]"
            try:
                rate = float(args[2]) if len(args) > 2 else None
            except ValueError:
                return "rate must be a number"
            return fleet.start_sensor_attack(v, args[1].lower(), now, rate=rate)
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
