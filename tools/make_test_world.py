#!/usr/bin/env python3
"""
TEST FIXTURE ONLY - builds a synthetic 'world' (curvy roads, side streets, ghat terrain)
with the same file format as tools/fetch_world.py, so the real-road code paths can be
tested without internet. Never use this output as real data.

    python tools/make_test_world.py /tmp/testworld
"""
import json, math, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "simulator"))
import shadowcheck_sim as sim  # noqa: E402

out = sys.argv[1] if len(sys.argv) > 1 else "/tmp/testworld"
os.makedirs(out, exist_ok=True)
spec = dict(sim.ROUTES_SPEC)
spec["R3"] = dict(spec["R3"], name="Expressway Kiwale -> Lonavala -> Khopoli (ghat)",
                  points=spec["R3"]["points"] + [(18.7858, 73.3442)])

def curvy(points, step=10.0, amp=35.0, period=900.0):
    r = sim.Route("x", {"name": "", "kind": "", "points": points})
    pts, d = [], 0.0
    while d <= r.length:
        lat, lon, b = r.at(d)
        w = amp * math.sin(2 * math.pi * d / period)
        pts.append(sim.offset(lat, lon, w * math.cos(math.radians(b + 90)), w * math.sin(math.radians(b + 90))))
        d += step
    return [(round(a, 6), round(o, 6)) for a, o in pts]

routes = {rid: {"name": s["name"], "kind": s["kind"], "points": curvy(s["points"])} for rid, s in spec.items()}
roads = []
for r in routes.values():
    pts = r["points"]
    roads.append(pts)
    for k in range(0, len(pts) - 1, 30):            # side streets every ~300 m
        (la, lo), (la2, lo2) = pts[k], pts[k + 1]
        b = math.radians(sim.bearing(la, lo, la2, lo2) + 90)
        a1 = sim.offset(la, lo, -250 * math.cos(b), -250 * math.sin(b))
        a2 = sim.offset(la, lo, 250 * math.cos(b), 250 * math.sin(b))
        roads.append([a1, a2])

lats = [p[0] for r in routes.values() for p in r["points"]]
lons = [p[1] for r in routes.values() for p in r["points"]]
lat0, lon0, step = min(lats) - 0.03, min(lons) - 0.03, 0.004
rows = int((max(lats) + 0.03 - lat0) / step) + 2
cols = int((max(lons) + 0.03 - lon0) / step) + 2
z = []
for i in range(rows):
    for j in range(cols):
        lat, lon = lat0 + i * step, lon0 + j * step
        h = 560 + 25 * math.sin(lat * 90) + 20 * math.cos(lon * 70)      # rolling plateau
        if lon < 73.42:                                                    # ghat drop to Khopoli
            h -= min(1.0, (73.42 - lon) / 0.07) * 500
        z.append(round(h, 1))
with open(os.path.join(out, "routes.json"), "w") as f: json.dump(routes, f)
with open(os.path.join(out, "roads.json"), "w") as f: json.dump(roads, f)
with open(os.path.join(out, "elevation.json"), "w") as f:
    json.dump({"lat0": lat0, "lon0": lon0, "step": step, "rows": rows, "cols": cols, "z": z}, f)
rts = {rid: sim.Route(rid, {"name": r["name"], "kind": r["kind"], "points": r["points"]}) for rid, r in routes.items()}
sim.write_towers(sim.build_towers(rts), os.path.join(out, "towers.csv"))
print("test world ->", out, {n: os.path.getsize(os.path.join(out, n)) // 1024 for n in os.listdir(out)}, "KB")
