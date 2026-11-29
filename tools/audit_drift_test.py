"""Trip-audit detection test: 12 cars under slow stealth drift (0.3-1.0 m/s, along-road and sideways)
for 25 min with audits requested every 5 min, 12 clean cars alongside. Reports when each car's audit
turns non-consistent and which cars got the audit_confirmed alert (audit far + two failed cell challenges)."""
import sys, argparse, random, collections, pickle
import os
os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = ["tools", "simulator", "transforms/detector"]
import acceptance as A, shadowcheck_sim as sim
from detector import Detector, load_towers
from audit import TripAuditor
from challenge import ChallengeManager
from world import Dem, RoadIndex
W = "data/world"
seed = int(sys.argv[1]) if len(sys.argv) > 1 else 7
f = sim.Fleet(argparse.Namespace(per_route=6, seed=seed, auto_rate=0, world=W), A.NullGT())
T = load_towers(W + "/towers.csv")
aud = TripAuditor(T, random_every_s=10**9, rng=random.Random(seed), log=lambda s: None)
aud.load(__import__("json").load(open("data/world/handover_map.json")))
d = Detector(T, log=lambda s: None, roads=RoadIndex.load(W + "/roads.json"), dem=Dem.load(W + "/elevation.json"),
             challenges=ChallengeManager(T, rng=random.Random(seed), log=lambda s: None), auditor=aud)
class R(A.Run):
    def __init__(s, f, d, seed): super().__init__(f, d, seed); s.audits = []; s.ch = []; s.res = []
    def feed(s, msgs, base):
        for m in msgs:
            arr = max(s.t + 0.05 + s.rng.uniform(0, .8), s.last_arr); s.last_arr = arr
            for ev in s.det.process(m, arr):
                if ev.get("type") == "challenge": s.fleet.queue_challenge(ev, s.t); s.ch.append((s.t, ev["vehicle_id"], ev.get("trigger")))
                if ev.get("type") == "alert" and ev["state"] == "active": s.alerts.append((s.t, ev["vehicle_id"], ev["label"], tuple(ev["signals_triggered"])))
                if ev.get("type") == "trip_audit": s.audits.append((s.t, ev))
                if ev.get("type") == "challenge_result": s.res.append((s.t, ev["vehicle_id"], ev["trigger"], ev["result"], ev["towers"]))
                if ev.get("type") == "challenge_result" and ev["result"] in ("failed", "disagrees", "forged") and ev["vehicle_id"] not in plan: print("CLEANCH", round(s.t - A.T0), ev["vehicle_id"], ev["trigger"], ev["result"], ev["detail"])
r = R(f, d, seed); r.step(600)
import detector as D
plan = {}
rates = [0.3, 0.6, 1.0]
for i, v in enumerate(list(f.vehicles.values())[:12]):
    kind = "stealth_lateral" if i % 2 else "stealth_drift"
    rate = rates[i % 3]
    print(v.id, kind, rate, f.start_attack(v, kind, r.t, duration=None, rate=rate))
    plan[v.id] = (kind, rate, r.t)
clean = [v.id for v in list(f.vehicles.values())[12:]]
for k in range(5):
    r.step(300)
    for v in f.vehicles.values():
        aud.request(d.vehicles[v.id]) if v.id in d.vehicles else None
r.step(120)
first_alert = {}
for t, vid, lab, sig in r.alerts:
    first_alert.setdefault(vid, (round(t - A.T0 - 600), lab, sig))
for vid, (kind, rate, t0) in plan.items():
    aus = [(round(t - t0), e["verdict"], e["diagnosis"]) for t, e in r.audits if e["vehicle_id"] == vid]
    print(vid, kind, rate, "| audits:", [a for a in aus if a[0] % 300 > 250 or a[0] % 300 < 5])
print("clean cars alerts:", {v: first_alert[v] for v in clean if v in first_alert})
print("clean audits:", collections.Counter((e["verdict"]) for t, e in r.audits if e["vehicle_id"] in clean))
print("challenges:", collections.Counter(tr for _, _, tr in r.ch))
print("results:", collections.Counter((("clean" if v in clean else "attacked"), tr, res) for _, v, tr, res, _ in r.res))
for t, e in r.audits:
    if e["vehicle_id"] in clean and e["verdict"] == "inconsistent":
        print("CLEAN INCONS", e["vehicle_id"], [x for x in e["totals"] if x["band"] not in ("agrees",)], e["trilateration"] and e["trilateration"]["z"])

import math
def stat(rows):
    e = [25 * math.log10(max(x["d_gps_m"], 30) / max(x["d_rssi_m"], 30)) for x in rows]
    return sum(v * v for v in e) / (3.2 ** 2), len(e)
for grp in ("clean", "attacked_late"):
    vals = []
    for t, v, tr, res, rows in r.res:
        if len(rows) < 3: continue
        if grp == "clean" and v in clean: vals.append(stat(rows)[0] / len(rows))
        if grp == "attacked_late" and v in plan and t - plan[v][2] > 600: vals.append(stat(rows)[0] / len(rows))
    vals.sort()
    print(grp, len(vals), "chi2/k p50 %.2f p90 %.2f p99 %.2f" % (vals[len(vals)//2], vals[int(.9*len(vals))], vals[int(.99*(len(vals)-1))]), "frac>2.6:", round(sum(x > 2.6 for x in vals) / len(vals), 2))
ac = sorted({(round(t - A.T0 - 600), v) for t, v, lab, sig in r.alerts if "audit_confirmed" in sig})
print("audit_confirmed alerts:", ac)
print("cars confirmed by audit:", sorted({v for _, v in ac}))
