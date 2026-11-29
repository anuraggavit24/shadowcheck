#!/usr/bin/env python3
"""
Detector performance benchmark: 24 / 100 / 500 / 1000 simulated vehicles.

Telemetry is generated first (simulator time, not measured), then fed through the full detector
(signatures + challenges + trip audits + maintenance) one message at a time, as main.py does.
Measures wall-clock throughput, per-message processing latency (p50 / p95 / p99), CPU time and peak
memory of this process. One CPU core (Python), no broker: this is the detector's own cost, not Kafka's.

    python tools/bench.py [--sizes 24,100,500,1000] [--seconds 120]
"""
import argparse
import gc
import json
import os
import random
import resource
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "simulator"), os.path.join(ROOT, "transforms", "detector")]
import shadowcheck_sim as sim                      # noqa: E402
from audit import TripAuditor                      # noqa: E402
from challenge import ChallengeManager             # noqa: E402
from detector import Detector, load_towers         # noqa: E402
from sensors import SensorAuth                     # noqa: E402
from world import Dem, RoadIndex                   # noqa: E402

SECRET = "bench-secret"


class NullGT:
    def log(self, **kw):
        pass


class Sink:
    def __init__(self):
        self.buf = []

    def send(self, m):
        self.buf.append(m)


def pct(xs, p):
    return xs[min(len(xs) - 1, int(p * (len(xs) - 1)))]


def bench(n, seconds, world):
    per_route = max(1, round(n / 4))
    fleet = sim.Fleet(argparse.Namespace(per_route=per_route, seed=3, auto_rate=0, world=world,
                                         sensor_key=SECRET), NullGT())
    towers = load_towers(os.path.join(world, "towers.csv"))
    sink, t, stream = Sink(), 1_800_000_000.0, []
    g0 = time.time()
    for _ in range(seconds):
        t += 1.0
        fleet.tick(1.0, t, sink)
        stream += [(t, m) for m in sink.buf]
        sink.buf.clear()
    gen_s = time.time() - g0
    # messages go through JSON like on the wire
    wire = [(ts, json.dumps(m).encode()) for ts, m in stream]
    aud = TripAuditor(towers, random_every_s=300, rng=random.Random(1), log=lambda s: None)
    hp = os.path.join(world, "handover_map.json")
    if os.path.exists(hp):
        aud.load(json.load(open(hp)))
    det = Detector(towers, log=lambda s: None, roads=RoadIndex.load(os.path.join(world, "roads.json")),
                   dem=Dem.load(os.path.join(world, "elevation.json")),
                   challenges=ChallengeManager(towers, rng=random.Random(1), log=lambda s: None),
                   auth=SensorAuth(SECRET), auditor=aud)
    gc.collect()
    lat = []
    out_n = 0
    c0, w0 = time.process_time(), time.perf_counter()
    for ts, raw in wire:
        a = time.perf_counter()
        msg = json.loads(raw)
        evs = det.process(msg, ts + 0.1)
        for ev in evs:
            json.dumps(ev)                      # serialisation for the producer
        out_n += len(evs)
        lat.append(time.perf_counter() - a)
    wall, cpu = time.perf_counter() - w0, time.process_time() - c0
    lat.sort()
    rss_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0
    return {"vehicles": len(fleet.vehicles), "messages": len(wire), "sim_seconds": seconds,
            "gen_s": round(gen_s, 1), "wall_s": round(wall, 2), "cpu_s": round(cpu, 2),
            "msgs_per_s": round(len(wire) / wall), "realtime_factor": round(len(wire) / wall / len(fleet.vehicles), 1),
            "p50_ms": round(pct(lat, 0.5) * 1000, 3), "p95_ms": round(pct(lat, 0.95) * 1000, 3),
            "p99_ms": round(pct(lat, 0.99) * 1000, 3), "max_ms": round(lat[-1] * 1000, 2),
            "events_out": out_n, "errors": det.stats["errors"], "peak_rss_mb_process": round(rss_mb, 1)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sizes", default="24,100,500,1000")
    ap.add_argument("--seconds", type=int, default=120)
    ap.add_argument("--world", default=os.path.join(ROOT, "data", "world"))
    ap.add_argument("--json", default="")
    a = ap.parse_args()
    rows = []
    print(f"{'cars':>6}{'msgs':>9}{'msg/s':>9}{'x realtime':>11}{'p50 ms':>9}{'p95 ms':>9}{'p99 ms':>9}"
          f"{'max ms':>9}{'cpu s':>8}{'peak RSS MB':>13}{'errors':>8}")
    for n in [int(x) for x in a.sizes.split(",")]:
        r = bench(n, a.seconds, a.world)
        rows.append(r)
        print(f"{r['vehicles']:>6}{r['messages']:>9}{r['msgs_per_s']:>9}{r['realtime_factor']:>11}{r['p50_ms']:>9}"
              f"{r['p95_ms']:>9}{r['p99_ms']:>9}{r['max_ms']:>9}{r['cpu_s']:>8}{r['peak_rss_mb_process']:>13}"
              f"{r['errors']:>8}", flush=True)
    print("\n'x realtime' = how many times faster than the fleet produces data (1 msg/s/car) on ONE core.")
    print("Peak RSS is the whole benchmark process (includes the simulator and the generated stream).")
    if a.json:
        json.dump(rows, open(a.json, "w"), indent=1)


if __name__ == "__main__":
    main()
