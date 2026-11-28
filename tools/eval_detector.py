#!/usr/bin/env python3
"""
Offline evaluation: run the simulator fleet through the detector in simulated
time (no Kafka), inject attacks / faults / bad data, and score detections
against ground truth.

    python tools/eval_detector.py --episodes 8 --seed 7
"""

import argparse
import os
import random
import sys
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "simulator"))
sys.path.insert(0, os.path.join(ROOT, "transforms", "detector"))

import shadowcheck_sim as sim                     # noqa: E402
from detector import Detector, load_towers        # noqa: E402
from world import Dem, RoadIndex                  # noqa: E402

GRACE_S = 60


class NullGT:
    def log(self, **kw):
        pass


class Collect:
    def __init__(self):
        self.buf = []
        self.sent = 0
        self.errors = 0

    def send(self, m):
        self.buf.append(m)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--episodes", type=int, default=8)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--per-route", type=int, default=6)
    ap.add_argument("--event-s", type=int, default=180)
    ap.add_argument("--gap-s", type=int, default=90)
    ap.add_argument("--latency", type=float, default=0.05)
    ap.add_argument("--world", default=os.path.join(ROOT, "data", "world"),
                    help="world folder (real routes/roads/terrain); built-in routes if missing")
    ap.add_argument("--jitter", type=float, default=0.8, help="random extra delivery delay per message (s)")
    args = ap.parse_args()

    rng = random.Random(args.seed)
    fleet = sim.Fleet(argparse.Namespace(per_route=args.per_route, seed=args.seed, auto_rate=0,
                                         world=args.world), NullGT())
    towers_csv = os.path.join("/tmp" if os.name != "nt" else os.environ.get("TEMP", "."), "eval_towers.csv")
    sim.write_towers(fleet.towers, towers_csv)
    det = Detector(load_towers(towers_csv), log=lambda s: None,
                   roads=RoadIndex.load(os.path.join(args.world, "roads.json")),
                   dem=Dem.load(os.path.join(args.world, "elevation.json")),
                   structures=RoadIndex.load(os.path.join(args.world, "structures.json")))
    print(f"world: {'real/fixture roads' if fleet.real_world else 'built-in'}, roads={det.roads is not None}, "
          f"terrain={det.dem is not None}")
    sink = Collect()

    t = 1_800_000_000.0
    events = []                       # dicts: vid, label, kind, start, end, scope
    alerts = []                       # (time, vid, label, alert_id)

    def step(seconds):
        nonlocal t
        for _ in range(int(seconds)):
            t += 1.0
            fleet.tick(1.0, t, sink)
            for m in sink.buf:
                for ev in det.process(m, t + args.latency + rng.uniform(0, args.jitter)):
                    if ev.get("type") == "alert" and ev["state"] == "active":
                        alerts.append((t, ev["vehicle_id"], ev["label"], ev["alert_id"]))
            sink.buf.clear()

    step(150)                                         # warm-up, clean

    kinds = [("attack", "drift"), ("attack", "jump"), ("attack", "clock"), ("attack", "freeze"), ("regional", None),
             ("fault", "gps_dropout"), ("fault", "frozen_gps"), ("fault", "tyre_leak"), ("fault", "fuel_leak"),
             ("dq", "bad_values"), ("dq", "bad_types"), ("dq", "duplicate"), ("dq", "missing_fields")]
    vids = list(fleet.vehicles)
    for _ in range(args.episodes):
        chosen = rng.sample(vids, 6)
        start = t
        for vid, (cat, kind) in zip(chosen, rng.sample(kinds, 6)):
            v = fleet.vehicles[vid]
            if v.event:
                continue
            if cat == "attack":
                fleet.start_attack(v, kind, t)
            elif cat == "regional":
                fleet.start_regional(v, 2500, t)
            elif cat == "fault":
                fleet.start_fault(v, kind, t)
            else:
                fleet.start_dq(v, kind, t)
        active = {vid: dict(v.event) for vid, v in fleet.vehicles.items() if v.event}
        step(args.event_s)
        for vid, ev in active.items():
            events.append({"vid": vid, "label": ev["label"], "kind": ev["kind"], "start": start,
                           "end": t, "scope": ev["scope"]})
            fleet.clear(fleet.vehicles[vid])
        step(args.gap_s)

    # ---------------------------------------------------------------- scoring
    by_kind = defaultdict(lambda: {"n": 0, "hit": 0, "ttd": []})
    for e in events:
        k = by_kind[e["kind"]]
        k["n"] += 1
        hits = [a for a in alerts if a[1] == e["vid"] and a[2] == e["label"]
                and e["start"] <= a[0] <= e["end"] + GRACE_S]
        if hits:
            k["hit"] += 1
            k["ttd"].append(min(a[0] for a in hits) - e["start"])

    def covered(vid, label, at):
        return any(e["vid"] == vid and e["label"] == label and e["start"] <= at <= e["end"] + GRACE_S
                   for e in events)

    false_eps = defaultdict(set)
    total_eps = defaultdict(set)
    for at, vid, label, aid in alerts:
        total_eps[label].add(aid)
        if not covered(vid, label, at):
            false_eps[label].add((aid, vid))

    print(f"\nsimulated {int(t - 1_800_000_000)} s, {len(fleet.vehicles)} vehicles, "
          f"{len(events)} injected events, {det.stats['telemetry']} telemetry msgs\n")
    print(f"{'event kind':<16}{'detected':>10}{'rate':>8}{'median TTD':>12}")
    tot_n = tot_hit = 0
    for kind in sorted(by_kind):
        k = by_kind[kind]
        tot_n += k["n"]
        tot_hit += k["hit"]
        ttd = sorted(k["ttd"])
        med = f"{ttd[len(ttd) // 2]:.0f}s" if ttd else "-"
        print(f"{kind:<16}{k['hit']:>5}/{k['n']:<4}{k['hit'] / k['n']:>8.0%}{med:>12}")
    print(f"{'TOTAL':<16}{tot_hit:>5}/{tot_n:<4}{tot_hit / max(tot_n, 1):>8.0%}")
    print("\nalert episodes by label (false = outside any matching injected event):")
    for label in sorted(set(total_eps) | set(false_eps)):
        fe = false_eps[label]
        print(f"  {label:<18} total={len(total_eps[label]):<4} false={len(fe):<4} "
              f"{sorted(v for _, v in fe)[:12]}")


if __name__ == "__main__":
    main()
