#!/usr/bin/env python3
"""
Red-team evaluation: an attacker who knows the detector. Measures, per attack type and
drift rate, whether the car gets flagged, with which label, how fast, and how far the
attacker moved the reported position before detection (or in total, if never caught).

    python tools/redteam.py --world data/world [--challenges]

"as attack / as fault" is the FIRST label. "attack label" counts cars that reached the
suspected_attack label at any point (labels upgrade, e.g. after a failed challenge), and
"to attack label" is the median time until then. Measured on simulated data.
"""
import argparse, os, random, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "simulator"))
sys.path.insert(0, os.path.join(ROOT, "transforms", "detector"))
import shadowcheck_sim as sim                              # noqa: E402
from challenge import ChallengeManager                     # noqa: E402
from detector import Detector, load_towers, haversine      # noqa: E402
from world import Dem, RoadIndex                           # noqa: E402


class NullGT:
    def log(self, **kw):
        pass


class Collect:
    def __init__(self):
        self.buf = []

    def send(self, m):
        self.buf.append(m)


def run(world, kind, rate, seed, attack_s, cold_start=False, challenges=False):
    fleet = sim.Fleet(argparse.Namespace(per_route=6, seed=seed, auto_rate=0, world=world), NullGT())
    tw = os.path.join(world, "towers.csv")
    towers = load_towers(tw)

    def mk():
        mgr = ChallengeManager(towers, rng=random.Random(seed), log=lambda s: None) if challenges else None
        return Detector(towers, log=lambda s: None,
                        roads=RoadIndex.load(os.path.join(world, "roads.json")),
                        dem=Dem.load(os.path.join(world, "elevation.json")),
                        structures=RoadIndex.load(os.path.join(world, "structures.json")),
                        challenges=mgr)
    det = mk()
    rng = random.Random(seed)
    sink, t = Collect(), 1_800_000_000.0

    def tick():
        nonlocal t
        t += 1.0
        fleet.tick(1.0, t, sink)
        out = []
        for m in sink.buf:
            for ev in det.process(m, t + 0.05 + rng.uniform(0, 0.8)):
                if ev.get("type") == "challenge":
                    fleet.queue_challenge(ev, t)
                out.append((m, ev))
        sink.buf.clear()
        return out

    for _ in range(200):                                    # clean warm-up
        tick()
    victims = list(fleet.vehicles.values())[::4]           # 6 cars, one per route position
    for v in victims:
        fleet.start_attack(v, kind, t, rate=rate)
    if cold_start:                                          # detector restarts mid-attack
        det = mk()
    res = {v.id: {"first": None, "label": None, "off_at_detect": None, "max_off": 0.0,
                  "attack_at": None} for v in victims}
    start = t
    for _ in range(attack_s):
        for m, ev in tick():
            vid = m.get("vehicle_id")
            if vid not in res:
                continue
            v = fleet.vehicles[vid]
            g = m.get("gps") or {}
            if m.get("type") == "telemetry" and g.get("lat") is not None:
                off = haversine(v.lat, v.lon, g["lat"], g["lon"])
                res[vid]["max_off"] = max(res[vid]["max_off"], off)
                res[vid]["_off"] = off
            if ev.get("type") == "alert" and ev["state"] == "active" and res[vid]["first"] is None:
                res[vid]["first"] = t - start
                res[vid]["label"] = ev["label"]
                res[vid]["off_at_detect"] = res[vid].get("_off", 0.0)
            if (ev.get("type") == "alert" and ev["state"] == "active" and ev["label"] == "suspected_attack"
                    and res[vid]["attack_at"] is None):
                res[vid]["attack_at"] = t - start
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--world", default=os.path.join(ROOT, "data", "world"))
    ap.add_argument("--attack-s", type=int, default=300)
    ap.add_argument("--seeds", default="3,5")
    ap.add_argument("--challenges", action="store_true", help="enable the challenge-response loop")
    args = ap.parse_args()
    seeds = [int(x) for x in args.seeds.split(",")]
    cases = [("drift", None, False)]
    for kind in ("stealth_drift", "stealth_lateral", "hop_reset"):
        for rate in (0.1, 0.3, 1.0):
            cases.append((kind, rate, False))
    cases.append(("stealth_lateral", 0.3, True))
    print(f"challenge loop: {'ON' if args.challenges else 'off'}")
    print(f"{'attack':<26}{'caught':>8}{'as attack':>11}{'as fault':>10}{'median TTD':>12}"
          f"{'median m at catch':>19}{'worst m uncaught':>18}{'attack label':>14}{'to attack label':>17}")
    for kind, rate, cold in cases:
        rows = []
        for sd in seeds:
            rows += list(run(args.world, kind, rate, sd, args.attack_s, cold, args.challenges).values())
        caught = [r for r in rows if r["first"] is not None]
        att = sum(1 for r in caught if r["label"] == "suspected_attack")
        flt = sum(1 for r in caught if r["label"] == "sensor_fault")
        ttd = sorted(r["first"] for r in caught)
        offs = sorted(r["off_at_detect"] for r in caught)
        unc = [r["max_off"] for r in rows if r["first"] is None]
        ever = sorted(r["attack_at"] for r in rows if r["attack_at"] is not None)
        name = f"{kind}{'' if rate is None else f' {rate} m/s'}{' +restart' if cold else ''}"
        print(f"{name:<26}{len(caught):>4}/{len(rows):<3}{att:>11}{flt:>10}"
              f"{(f'{ttd[len(ttd)//2]:.0f}s' if ttd else '-'):>12}"
              f"{(f'{offs[len(offs)//2]:.0f}' if offs else '-'):>19}"
              f"{(f'{max(unc):.0f}' if unc else '-'):>18}"
              f"{len(ever):>10}/{len(rows):<3}{(f'{ever[len(ever)//2]:.0f}s' if ever else '-'):>17}")


if __name__ == "__main__":
    main()
