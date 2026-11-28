#!/usr/bin/env python3
"""
Restart test: simulator restarts mid-run (same vehicle IDs, seq back to 1, new positions,
odometers, tyres and clocks) while the detector keeps running. A clean fleet must raise
no attack or fault alerts across the restart.

    python tools/restart_test.py --world data/world --seeds 3,5,7
"""
import argparse, os, random, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "simulator"))
sys.path.insert(0, os.path.join(ROOT, "transforms", "detector"))
import shadowcheck_sim as sim                       # noqa: E402
from detector import Detector, load_towers          # noqa: E402
from world import Dem, RoadIndex                    # noqa: E402


class NullGT:
    def log(self, **kw):
        pass


class Collect:
    def __init__(self):
        self.buf = []

    def send(self, m):
        self.buf.append(m)


def fleet(world, seed):
    return sim.Fleet(argparse.Namespace(per_route=6, seed=seed, auto_rate=0, world=world), NullGT())


def run(world, seed, before_s, after_s, gap_s, attack_before):
    f = fleet(world, seed)
    det = Detector(load_towers(os.path.join(world, "towers.csv")), log=lambda s: None,
                   roads=RoadIndex.load(os.path.join(world, "roads.json")),
                   dem=Dem.load(os.path.join(world, "elevation.json")),
                   structures=RoadIndex.load(os.path.join(world, "structures.json")))
    rng = random.Random(seed)
    sink, t = Collect(), 1_800_000_000.0
    alerts, resets = [], []

    def tick(fl, phase):
        nonlocal t
        t += 1.0
        fl.tick(1.0, t, sink)
        for m in sink.buf:
            for ev in det.process(m, t + 0.05 + rng.uniform(0, 0.8)):
                if ev.get("type") == "alert" and ev["state"] == "active":
                    alerts.append((phase, ev["vehicle_id"], ev["label"]))
                elif ev.get("type") == "device_reset":
                    resets.append(ev)
        sink.buf.clear()

    if attack_before:
        for _ in range(150):
            tick(f, "warm")
        f.start_attack(f.vehicles["V07"], "jump", t)
        for _ in range(before_s - 150):
            tick(f, "before")
    else:
        for _ in range(before_s):
            tick(f, "before")
    t += gap_s                                      # simulator down for a moment
    f2 = fleet(world, seed + 1000)                  # restarted: fresh fleet, same IDs
    for _ in range(after_s):
        tick(f2, "after")
    return alerts, resets


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--world", default=os.path.join(ROOT, "data", "world"))
    ap.add_argument("--seeds", default="3,5,7")
    ap.add_argument("--gap-s", type=float, default=5)
    args = ap.parse_args()
    for sd in [int(x) for x in args.seeds.split(",")]:
        alerts, resets = run(args.world, sd, 300, 400, args.gap_s, attack_before=False)
        after = sorted({(v, l) for p, v, l in alerts if p == "after"})
        print(f"seed {sd} clean restart:  resets={len(resets):<3} false alerts after restart={len(after)} {after[:8]}")
        alerts, resets = run(args.world, sd, 300, 400, args.gap_s, attack_before=True)
        before = sorted({(v, l) for p, v, l in alerts if p == "before"})
        after = sorted({(v, l) for p, v, l in alerts if p == "after"})
        sus = [r["vehicle_id"] for r in resets if r.get("suspicious")]
        print(f"seed {sd} attack->restart: caught before={before} after={after} suspicious_resets={sus}")


if __name__ == "__main__":
    main()
