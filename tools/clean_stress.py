#!/usr/bin/env python3
"""
False-alarm stress test: clean driving (no attacks) under realistic nuisances.
    python tools/clean_stress.py --world data/world --minutes 60
Scenarios: baseline, new/worn tyres (odometer scale error), urban multipath, both.
"""
import argparse, collections, os, random, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "simulator"))
sys.path.insert(0, os.path.join(ROOT, "transforms", "detector"))
import shadowcheck_sim as sim                     # noqa: E402
from detector import Detector, load_towers        # noqa: E402
from world import Dem, RoadIndex                  # noqa: E402


class NullGT:
    def log(self, **kw):
        pass


class Collect:
    def __init__(self):
        self.buf = []

    def send(self, m):
        self.buf.append(m)


def run(world, seed, minutes, odo_error, multipath):
    fleet = sim.Fleet(argparse.Namespace(per_route=6, seed=seed, auto_rate=0, world=world,
                                         odo_error=odo_error, multipath=multipath), NullGT())
    det = Detector(load_towers(os.path.join(world, "towers.csv")), log=lambda s: None,
                   roads=RoadIndex.load(os.path.join(world, "roads.json")),
                   dem=Dem.load(os.path.join(world, "elevation.json")),
                   structures=RoadIndex.load(os.path.join(world, "structures.json")))
    rng, sink, t = random.Random(seed), Collect(), 1_800_000_000.0
    alerts = collections.Counter()
    for _ in range(minutes * 60):
        t += 1.0
        fleet.tick(1.0, t, sink)
        for m in sink.buf:
            for ev in det.process(m, t + 0.05 + rng.uniform(0, 0.8)):
                if ev.get("type") == "alert" and ev["state"] == "active" and ev["alert_id"] not in alerts:
                    alerts[ev["alert_id"]] = (ev["label"], tuple(ev["signals_triggered"]))
        sink.buf.clear()
    return list(alerts.values())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--world", default=os.path.join(ROOT, "data", "world"))
    ap.add_argument("--minutes", type=int, default=60)
    ap.add_argument("--seeds", default="3,5")
    args = ap.parse_args()
    seeds = [int(x) for x in args.seeds.split(",")]
    vh = len(seeds) * 24 * args.minutes / 60.0
    for name, odo, mp in (("baseline", 0.0, False), ("new/worn tyres (+-3% odometer)", 0.03, False),
                          ("urban multipath", 0.0, True), ("tyres + multipath", 0.03, True)):
        eps = []
        for sd in seeds:
            eps += run(args.world, sd, args.minutes, odo, mp)
        by = collections.Counter(lbl for lbl, _ in eps)
        sig = collections.Counter(s for _, ss in eps for s in ss)
        print(f"{name:<32} {vh:.0f} vehicle-h  alert episodes: {dict(by) or 'none'}"
              f"{'  signals: ' + str(dict(sig.most_common(4))) if sig else ''}")


if __name__ == "__main__":
    main()
