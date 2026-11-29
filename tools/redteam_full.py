#!/usr/bin/env python3
"""
Full red-team matrix (Round 4): GPS manipulation, stealth attacks, source-forged sensor attacks
(valid signatures), post-signing tampering, cell forgery, coordinated multi-sensor spoofing, multi-car
attacks, and attacks combined with urban multipath, network outages and detector restarts.

Every run uses the complete detector: signed sensors (SENSOR_KEY_SECRET shared with the simulator),
the challenge-response loop, the trip auditor with the learned handover map, and the maintenance
module. All on SIMULATED data - nothing here touches a real vehicle or radio.

Per scenario, for the attacked cars:
  caught        any alert (attack / sensor fault) or maintenance ticket on the car
  attack        reached the suspected_attack label at any time
  fault/ticket  flagged only as a sensor fault / maintenance ticket (right car, not called an attack)
  TTD           median seconds from attack start to the first flag
  m@catch       median reported-vs-true GPS distance when first flagged (GPS kinds)
  worst miss    largest GPS displacement on a car that was never flagged
and for the other (clean) cars in the same run: false = cars with an alert or ticket.

    python tools/redteam_full.py [--seeds 3,5] [--attack-s 420] [--only wheel_up,coordinated] [--jobs 2]
"""
import argparse
import json
import multiprocessing as mp
import os
import random
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "simulator"), os.path.join(ROOT, "transforms", "detector")]
import shadowcheck_sim as sim                              # noqa: E402
from audit import TripAuditor                              # noqa: E402
from challenge import ChallengeManager                     # noqa: E402
from detector import Detector, load_towers, haversine      # noqa: E402
from sensors import SensorAuth                             # noqa: E402
from world import Dem, RoadIndex                           # noqa: E402

SECRET = "redteam-test-secret-not-for-production"
GPS_KINDS = {"jump", "drift", "freeze", "stealth_drift", "stealth_lateral", "hop_reset", "regional",
             "gps_replay", "gps_hdop_mask", "coordinated", "coordinated_full", "pair"}

# (name, category, kind, rate, variant)  variant: None | restart | outage | multipath
SCENARIOS = [
    # GPS manipulation (RF spoofing: position, time, signal)
    ("teleport (jump)", "attack", "jump", None, None),
    ("fast drift", "attack", "drift", None, None),
    ("freeze", "attack", "freeze", None, None),
    ("timestamp skew", "attack", "clock", None, None),
    ("road-following 0.3 m/s", "attack", "stealth_drift", 0.3, None),
    ("road-following 1.0 m/s", "attack", "stealth_drift", 1.0, None),
    ("lateral 0.3 m/s", "attack", "stealth_lateral", 0.3, None),
    ("lateral 1.0 m/s", "attack", "stealth_lateral", 1.0, None),
    ("periodic hops", "attack", "hop_reset", 0.3, None),
    ("GPS replay (120 s old)", "sattack", "gps_replay", None, None),
    ("GPS speed field x1.6", "sattack", "gps_speed_fake", None, None),
    ("GPS heading +90 deg", "sattack", "gps_heading_fake", None, None),
    ("GPS altitude +250 m", "sattack", "gps_alt_fake", None, None),
    ("C/N0 forged (strong, uniform)", "sattack", "gps_cn0_fake", None, None),
    ("satellite count forged", "sattack", "gps_sats_fake", None, None),
    ("drift masked as urban canyon", "sattack", "gps_hdop_mask", 0.5, None),
    ("jamming (regional)", "jam", "jam", None, None),
    ("regional spoof (many cars)", "regional", "regional", None, None),
    ("lateral 0.5 + urban multipath", "attack", "stealth_lateral", 0.5, "multipath"),
    ("lateral 0.5 + 60 s network outage", "attack", "stealth_lateral", 0.5, "outage"),
    ("lateral 0.5 + detector restart", "attack", "stealth_lateral", 0.5, "restart"),
    # source-forged sensors (valid signatures)
    ("wheel frozen", "sattack", "wheel_frozen", None, None),
    ("wheel x1.25", "sattack", "wheel_up", None, None),
    ("wheel x0.75", "sattack", "wheel_down", None, None),
    ("wheel random", "sattack", "wheel_random", None, None),
    ("wheel replay", "sattack", "wheel_replay", None, None),
    ("wheel slow bias", "sattack", "wheel_bias", None, None),
    ("odometer frozen", "sattack", "odo_frozen", None, None),
    ("odometer x1.5", "sattack", "odo_up", None, None),
    ("odometer x0.6", "sattack", "odo_down", None, None),
    ("odometer rollback 5 km", "sattack", "odo_rollback", None, None),
    ("odometer replay", "sattack", "odo_replay", None, None),
    ("fuel frozen", "sattack", "fuel_frozen", None, None),
    ("fuel +8 L", "sattack", "fuel_up", None, None),
    ("fuel -8 L", "sattack", "fuel_down", None, None),
    ("fuel replay", "sattack", "fuel_replay", None, None),
    ("fuel slowly rising", "sattack", "fuel_slow", None, None),
    ("tyre frozen", "sattack", "tyre_frozen", None, None),
    ("tyre +6 psi", "sattack", "tyre_up", None, None),
    ("tyre -7 psi", "sattack", "tyre_down", None, None),
    ("all tyres -6 psi", "sattack", "tyre_all_down", None, None),
    ("tyre slow fake leak", "sattack", "tyre_slow", None, None),
    ("IMU fake yaw", "sattack", "imu_yaw_fake", None, None),
    ("IMU frozen", "sattack", "imu_frozen", None, None),
    ("IMU replay", "sattack", "imu_replay", None, None),
    ("IMU fake acceleration", "sattack", "imu_accel_fake", None, None),
    ("RPM random", "sattack", "rpm_random", None, None),
    ("RPM frozen", "sattack", "rpm_frozen", None, None),
    ("RPM 0 while moving", "sattack", "rpm_zero_moving", None, None),
    ("ignition off while moving", "sattack", "ignition_off", None, None),
    ("serving cell forged", "sattack", "cell_forge", None, None),
    ("RSSI +15 dB", "sattack", "rssi_forge", None, None),
    ("cell report replay", "sattack", "cell_replay", None, None),
    # tampering after signing
    ("tamper fuel (post-sign)", "tamper", "fuel", None, None),
    ("tamper wheel (post-sign)", "tamper", "wheel", None, None),
    ("tamper odometer (post-sign)", "tamper", "odo", None, None),
    # coordinated
    ("GPS+wheel+odo+IMU coordinated 0.5", "sattack", "coordinated", 0.5, None),
    ("coordinated + forged cells (TCU owned)", "sattack", "coordinated_full", 0.5, None),
    ("coordinated 0.5 + detector restart", "sattack", "coordinated", 0.5, "restart"),
]


class NullGT:
    def log(self, **kw):
        pass


class Collect:
    def __init__(self):
        self.buf = []

    def send(self, m):
        self.buf.append(m)


def run(args):
    world, name, cat, kind, rate, variant, seed, attack_s, hmap = args
    fleet = sim.Fleet(argparse.Namespace(per_route=6, seed=seed, auto_rate=0, world=world,
                                         sensor_key=SECRET), NullGT())
    towers = load_towers(os.path.join(world, "towers.csv"))
    roads = RoadIndex.load(os.path.join(world, "roads.json"))
    dem = Dem.load(os.path.join(world, "elevation.json"))

    def mk():
        aud = TripAuditor(towers, random_every_s=300, rng=random.Random(seed), log=lambda s: None)
        if hmap:
            aud.load(hmap)
        return Detector(towers, log=lambda s: None, roads=roads, dem=dem,
                        challenges=ChallengeManager(towers, rng=random.Random(seed), log=lambda s: None),
                        auth=SensorAuth(SECRET), auditor=aud)
    det = mk()
    rng = random.Random(seed)
    sink, t = Collect(), 1_800_000_000.0
    held = []

    def tick(hold=False):
        nonlocal t
        t += 1.0
        fleet.tick(1.0, t, sink)
        msgs = list(sink.buf)
        sink.buf.clear()
        if hold:
            held.extend(msgs)
            return []
        if held:
            msgs = held + msgs
            held.clear()
        out = []
        for i, m in enumerate(msgs):
            arr = t + 0.05 + rng.uniform(0, 0.8) if len(msgs) < 200 else t + i * 0.002
            for ev in det.process(m, arr):
                if ev.get("type") == "challenge":
                    fleet.queue_challenge(ev, t)
                out.append((m, ev))
        return out

    cars = list(fleet.vehicles.values())
    if variant == "multipath":
        for v in cars:
            v.multipath = True
    for _ in range(240):
        tick()
    victims = cars[::4]
    if cat == "attack":
        for v in victims:
            fleet.start_attack(v, kind, t, rate=rate)
    elif cat == "sattack":
        for v in victims:
            fleet.start_sensor_attack(v, kind, t, rate=rate)
    elif cat == "tamper":
        for v in victims:
            fleet.start_tamper(v, kind, t)
    elif cat == "regional":
        fleet.start_regional(victims[0], 2500.0, t)
        victims = [v for v in cars if v.event and v.event["category"] == "attack"]
    elif cat == "jam":
        fleet.start_jam(victims[0], 2500.0, t)
        victims = [v for v in cars if v.event and v.event.get("kind") == "jam"]
    vids = {v.id for v in victims}
    res = {v.id: {"first": None, "how": None, "attack_at": None, "off_at": None, "max_off": 0.0} for v in victims}
    false_cars = set()
    start = t
    for i in range(attack_s):
        if variant == "restart" and i == 90:
            det = mk()
        hold = variant == "outage" and 90 <= i < 150
        for m, ev in tick(hold):
            vid = ev.get("vehicle_id") or m.get("vehicle_id")
            typ = ev.get("type")
            flag = None
            if typ == "alert" and ev.get("state") == "active":
                flag = {"suspected_attack": "attack", "sensor_fault": "fault"}.get(ev["label"], "dq")
            elif typ == "maintenance_ticket" and ev.get("state") == "open":
                flag = "ticket"
            elif typ == "incident" and ev.get("state") != "closed":
                for x in ev.get("vehicles") or []:
                    if x in res and res[x]["first"] is None:
                        res[x]["first"], res[x]["how"] = t - start, "attack"
            if vid in res:
                v = fleet.vehicles[vid]
                g = m.get("gps") or {}
                if m.get("type") == "telemetry" and g.get("lat") is not None and m.get("vehicle_id") == vid:
                    off = haversine(v.lat, v.lon, g["lat"], g["lon"])
                    res[vid]["max_off"] = max(res[vid]["max_off"], off)
                    res[vid]["_off"] = off
                if flag and flag != "dq" and res[vid]["first"] is None:
                    res[vid]["first"], res[vid]["how"] = t - start, flag
                    res[vid]["off_at"] = res[vid].get("_off", 0.0)
                if flag == "attack" and res[vid]["attack_at"] is None:
                    res[vid]["attack_at"] = t - start
            elif flag and flag != "dq" and vid and vid not in vids:
                if os.getenv("REDTEAM_DEBUG") and vid not in false_cars:
                    print(f"[false] {name} seed {seed} {vid} t+{t - start:.0f}s {typ} "
                          f"{ev.get('label') or ev.get('fault')} {ev.get('signals_triggered')}", flush=True)
                false_cars.add(vid)
    return name, seed, list(res.values()), len(cars) - len(victims), sorted(false_cars)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--world", default=os.path.join(ROOT, "data", "world"))
    ap.add_argument("--seeds", default="3,5")
    ap.add_argument("--attack-s", type=int, default=420)
    ap.add_argument("--only", default="")
    ap.add_argument("--jobs", type=int, default=max(1, os.cpu_count() or 1))
    ap.add_argument("--json", default="")
    a = ap.parse_args()
    seeds = [int(x) for x in a.seeds.split(",")]
    hpath = os.path.join(a.world, "handover_map.json")
    hmap = json.load(open(hpath)) if os.path.exists(hpath) else None
    only = {x.strip() for x in a.only.split(",") if x.strip()}
    scen = [s for s in SCENARIOS if not only or s[2] in only or s[0] in only]
    jobs = [(a.world, n, c, k, r, var, sd, a.attack_s, hmap) for (n, c, k, r, var) in scen for sd in seeds]
    t0 = time.time()
    with mp.Pool(a.jobs) as pool:
        results = pool.map(run, jobs)
    by = {}
    for name, seed, rows, n_clean, false_cars in results:
        b = by.setdefault(name, {"rows": [], "clean": 0, "false": 0})
        b["rows"] += rows
        b["clean"] += n_clean
        b["false"] += len(false_cars)
    print(f"red-team matrix: {len(scen)} scenarios x seeds {seeds}, {a.attack_s} s attacks, "
          f"signatures+challenges+audits+maintenance ON; wall {time.time() - t0:.0f} s\n")
    hdr = (f"{'scenario':<40}{'caught':>8}{'attack':>8}{'fault':>7}{'ticket':>7}{'TTD':>7}"
           f"{'m@catch':>9}{'worst miss m':>13}{'false cars':>12}")
    print(hdr)
    print("-" * len(hdr))
    summary = []
    for (name, cat, kind, rate, var) in scen:
        b = by[name]
        rows = b["rows"]
        caught = [r for r in rows if r["first"] is not None]
        how = lambda h: sum(1 for r in caught if r["how"] == h)    # noqa: E731
        att = sum(1 for r in rows if r["attack_at"] is not None or r["how"] == "attack")
        ttd = sorted(r["first"] for r in caught)
        gps = kind in GPS_KINDS
        offs = sorted(r["off_at"] for r in caught if r["off_at"] is not None)
        miss = [r["max_off"] for r in rows if r["first"] is None]
        line = (f"{name:<40}{len(caught):>4}/{len(rows):<3}{att:>8}{how('fault'):>7}{how('ticket'):>7}"
                f"{(f'{ttd[len(ttd) // 2]:.0f}s' if ttd else '-'):>7}"
                f"{(f'{offs[len(offs) // 2]:.0f}' if gps and offs else '-'):>9}"
                f"{(f'{max(miss):.0f}' if gps and miss else '-'):>13}"
                f"{b['false']:>6}/{b['clean']:<5}")
        print(line)
        summary.append({"scenario": name, "kind": kind, "cars": len(rows), "caught": len(caught), "attack": att,
                        "fault": how("fault"), "ticket": how("ticket"),
                        "ttd_median_s": ttd[len(ttd) // 2] if ttd else None,
                        "m_at_catch": offs[len(offs) // 2] if gps and offs else None,
                        "worst_miss_m": max(miss) if gps and miss else None,
                        "false_cars": b["false"], "clean_cars": b["clean"]})
    if a.json:
        with open(a.json, "w") as f:
            json.dump(summary, f, indent=1)


if __name__ == "__main__":
    main()
