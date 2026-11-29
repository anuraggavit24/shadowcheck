"""
Learn the fleet handover map offline and save it to <world>/handover_map.json.

Drives the simulated fleet with NO attacks or faults for --minutes, lets the trip auditor learn where
cars hand over between each pair of towers (and how far apart consecutive handovers are by odometer),
then writes the result. The detector loads the file at start-up so trip audits work from minute one
instead of after ~30 minutes of live learning.

Honest label: this map is learned from SIMULATED driving over the simulator's radio model. On real
roads it must be learned from real, trusted fleet traffic (the detector keeps learning live anyway).

  python tools/learn_handover_map.py --minutes 60 --seed 3
"""
import argparse
import json
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "simulator"),
                os.path.join(ROOT, "transforms", "detector")]

import acceptance as A                      # noqa: E402  (simulated-time harness)
import shadowcheck_sim as sim               # noqa: E402
from audit import TripAuditor               # noqa: E402
from detector import Detector, load_towers  # noqa: E402
from world import Dem, RoadIndex            # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--world", default=os.path.join(ROOT, "data", "world"))
    ap.add_argument("--minutes", type=int, default=60)
    ap.add_argument("--seed", type=int, default=3)
    ap.add_argument("--per-route", type=int, default=6)
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    w = a.world
    fleet = sim.Fleet(argparse.Namespace(per_route=a.per_route, seed=a.seed, auto_rate=0, world=w), A.NullGT())
    towers = load_towers(os.path.join(w, "towers.csv"))
    aud = TripAuditor(towers, random_every_s=10 ** 9, rng=random.Random(a.seed), log=lambda s: None)
    det = Detector(towers, log=lambda s: None, roads=RoadIndex.load(os.path.join(w, "roads.json")),
                   dem=Dem.load(os.path.join(w, "elevation.json")), auditor=aud)
    run = A.Run(fleet, det, a.seed)
    for _ in range(a.minutes):
        run.step(60)
    data = aud.export()
    usable = sum(1 for k in aud.spots if aud.spot(k))
    data["about"] = (f"learned from {a.minutes} min of simulated clean driving, {len(fleet.vehicles)} cars, "
                     f"seed {a.seed}; simulator radio model, not real roads")
    out = a.out or os.path.join(w, "handover_map.json")
    with open(out, "w") as f:
        json.dump(data, f, separators=(",", ":"))
    print(f"wrote {out}: {len(aud.spots)} tower pairs ({usable} usable), "
          f"{sum(1 for k in aud.roads if aud.road(*k))} learned road segments; "
          f"alerts during learning: {len(run.alerts)}")


if __name__ == "__main__":
    main()
