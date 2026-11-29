#!/usr/bin/env python3
"""
Long clean-fleet run with the COMPLETE detector (signed sensors, challenges, trip audits with the learned
handover map, maintenance): no attacks, no faults, 24 cars, some with urban multipath. Every alert,
ticket, failed challenge or non-consistent audit here is a false positive.

    python tools/clean_long.py --seed 11 --minutes 90
"""
import argparse
import collections
import json
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "simulator"), os.path.join(ROOT, "transforms", "detector")]
import acceptance as A                      # noqa: E402
import shadowcheck_sim as sim               # noqa: E402
from audit import TripAuditor               # noqa: E402
from challenge import ChallengeManager      # noqa: E402
from detector import Detector, load_towers  # noqa: E402
from sensors import SensorAuth              # noqa: E402
from world import Dem, RoadIndex            # noqa: E402

SECRET = "clean-long-secret"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=11)
    ap.add_argument("--minutes", type=int, default=90)
    ap.add_argument("--world", default=os.path.join(ROOT, "data", "world"))
    a = ap.parse_args()
    w = a.world
    fleet = sim.Fleet(argparse.Namespace(per_route=6, seed=a.seed, auto_rate=0, world=w, sensor_key=SECRET), A.NullGT())
    towers = load_towers(os.path.join(w, "towers.csv"))
    aud = TripAuditor(towers, random_every_s=300, rng=random.Random(a.seed), log=lambda s: None)
    hp = os.path.join(w, "handover_map.json")
    if os.path.exists(hp):
        aud.load(json.load(open(hp)))
    det = Detector(towers, log=lambda s: None, roads=RoadIndex.load(os.path.join(w, "roads.json")),
                   dem=Dem.load(os.path.join(w, "elevation.json")),
                   challenges=ChallengeManager(towers, rng=random.Random(a.seed), log=lambda s: None),
                   auth=SensorAuth(SECRET), auditor=aud)
    audits, results, tickets, alerts = collections.Counter(), collections.Counter(), collections.Counter(), []

    class R(A.Run):
        def feed(self, msgs, base):
            for m in msgs:
                arr = max(self.t + 0.05 + self.rng.uniform(0, .8), self.last_arr)
                self.last_arr = arr
                for ev in self.det.process(m, arr):
                    ty = ev.get("type")
                    if ty == "challenge":
                        self.fleet.queue_challenge(ev, self.t)
                    elif ty == "alert" and ev["state"] == "active":
                        alerts.append((ev["vehicle_id"], ev["label"], tuple(ev["signals_triggered"])))
                    elif ty == "trip_audit":
                        audits[(ev["verdict"], ev["diagnosis"])] += 1
                    elif ty == "challenge_result":
                        results[(ev["trigger"], ev["result"])] += 1
                    elif ty == "maintenance_ticket" and ev.get("state") == "open":
                        tickets[ev.get("fault")] += 1
    r = R(fleet, det, a.seed)
    r.step(a.minutes * 60)
    eps = sorted(set(alerts))
    vh = len(fleet.vehicles) * a.minutes / 60
    print(f"seed {a.seed}: {a.minutes} min x {len(fleet.vehicles)} cars = {vh:.0f} vehicle-hours, signing+challenges+audits ON")
    print(f"  alert episodes (car, label, signals): {eps or 'none'}")
    print(f"  attack-label cars: {sorted({v for v, l, _ in eps if l == 'suspected_attack'}) or 'none'}")
    print(f"  maintenance tickets: {dict(tickets) or 'none'}")
    print(f"  challenges: {dict(results)}")
    print(f"  audits: {dict(audits)}")
    print(f"  detector errors: {det.stats['errors']}")


if __name__ == "__main__":
    main()
