#!/usr/bin/env python3
"""
Fetch the real-world data ShadowCheck runs on, once, and store it in the repo so
the demo never needs the internet:

  data/world/routes.json     4 real road routes (OSRM, OpenStreetMap data)
  data/world/roads.json      road network around those routes (Overpass / OpenStreetMap)
  data/world/elevation.json  terrain grid over the area (Open-Meteo, Copernicus 90 m DEM)
  data/world/structures.json bridges / viaducts / tunnels along the routes (OpenStreetMap)
  data/world/towers.csv      SYNTHETIC cell towers placed along the real routes (label as such)

The same files are copied to transforms/detector/world/ for the detector image.

Run from the repo root (standard library only, no pip installs):
    python tools/fetch_world.py

Attribution (put in README / pitch): map data (c) OpenStreetMap contributors (ODbL);
routing by OSRM; elevation from Copernicus DEM via Open-Meteo.
"""

import json
import math
import os
import shutil
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "data", "world")
DETECTOR_WORLD = os.path.join(ROOT, "transforms", "detector", "world")
UA = {"User-Agent": "ShadowCheck-hackathon/1.0 (Team Sentinel; one-off data fetch)"}

# (lat, lon) waypoints; OSRM picks the real roads between them
ROUTES = {
    "R1": {"name": "Hinjewadi -> Shivajinagar", "kind": "city",
           "via": [(18.5913, 73.7389), (18.5590, 73.8078), (18.5308, 73.8475)]},
    "R2": {"name": "Kharadi -> Swargate", "kind": "city",
           "via": [(18.5515, 73.9348), (18.5362, 73.8940), (18.5018, 73.8636)]},
    "R3": {"name": "Expressway Kiwale -> Lonavala -> Khopoli (ghat)", "kind": "highway",
           "via": [(18.6633, 73.7090), (18.7537, 73.4086), (18.7858, 73.3442)]},
    "R4": {"name": "Hadapsar -> Katraj", "kind": "city",
           "via": [(18.5089, 73.9260), (18.5018, 73.8636), (18.4529, 73.8652)]},
}
ROAD_TYPES = ("motorway|motorway_link|trunk|trunk_link|primary|primary_link|secondary|"
              "secondary_link|tertiary|tertiary_link|unclassified|residential|living_street|service")
ROAD_BUFFER_M = 400
DEM_STEP_DEG = 0.004          # ~440 m grid
DEM_MARGIN_DEG = 0.03
OVERPASS_MIRRORS = ["https://overpass-api.de/api/interpreter",
                    "https://overpass.kumi.systems/api/interpreter",
                    "https://overpass.private.coffee/api/interpreter"]
DEM_CORRIDOR_M = 3000        # terrain only near the routes
ELEV_BATCH = 100              # coordinates per request
ELEV_PAUSE_S = 12             # ~500 coordinates/minute, under Open-Meteo's free per-minute limit
CHUNK_POINTS = 25             # query points per Overpass request (long routes are split)


def get_json(url, data=None, retries=4):
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, data=data, headers=UA)
            with urllib.request.urlopen(req, timeout=180) as r:
                return json.loads(r.read().decode())
        except Exception as exc:  # network hiccup / rate limit: back off and retry
            wait = 5 * (attempt + 1)
            print(f"   ! {exc} - retrying in {wait}s", flush=True)
            time.sleep(wait)
    sys.exit(f"failed after {retries} attempts: {url[:120]}")


def haversine(a, b):
    p1, p2 = math.radians(a[0]), math.radians(b[0])
    dp, dl = p2 - p1, math.radians(b[1] - a[1])
    h = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * 6371000.0 * math.asin(math.sqrt(min(1.0, h)))


def thin(points, min_gap_m):
    out = [points[0]]
    for p in points[1:]:
        if haversine(out[-1], p) >= min_gap_m:
            out.append(p)
    if out[-1] != points[-1]:
        out.append(points[-1])
    return out


def fetch_routes():
    routes = {}
    for rid, spec in ROUTES.items():
        coords = ";".join(f"{lon},{lat}" for lat, lon in spec["via"])
        url = (f"https://router.project-osrm.org/route/v1/driving/{coords}"
               f"?overview=full&geometries=geojson")
        print(f"-> route {rid} {spec['name']}", flush=True)
        js = get_json(url)
        if js.get("code") != "Ok":
            sys.exit(f"OSRM error for {rid}: {js.get('code')} {js.get('message')}")
        pts = [(round(lat, 6), round(lon, 6)) for lon, lat in js["routes"][0]["geometry"]["coordinates"]]
        pts = thin(pts, 8.0)
        length = sum(haversine(pts[i - 1], pts[i]) for i in range(1, len(pts)))
        print(f"   {len(pts)} points, {length / 1000:.1f} km", flush=True)
        routes[rid] = {"name": spec["name"], "kind": spec["kind"], "points": pts}
        time.sleep(1.0)
    return routes


def overpass(query):
    body = urllib.parse.urlencode({"data": query}).encode()
    for rnd in range(3):
        for mirror in OVERPASS_MIRRORS:
            try:
                req = urllib.request.Request(mirror, data=body, headers=UA)
                with urllib.request.urlopen(req, timeout=180) as r:
                    return json.loads(r.read().decode())
            except Exception as exc:
                print(f"   ! {mirror.split('/')[2]}: {exc}", flush=True)
                time.sleep(3)
        wait = 20 * (rnd + 1)
        print(f"   all mirrors busy - waiting {wait}s (round {rnd + 1}/3)", flush=True)
        time.sleep(wait)
    sys.exit("Overpass still failing - wait a few minutes and run again (finished routes are cached)")


def fetch_roads(routes):
    cache_dir = os.path.join(OUT, "_roads_cache")
    os.makedirs(cache_dir, exist_ok=True)
    ways = {}
    for rid, r in routes.items():
        cache = os.path.join(cache_dir, f"{rid}.json")
        if os.path.exists(cache):
            with open(cache) as f:
                got = {int(k): v for k, v in json.load(f).items()}
            print(f"-> roads around {rid}: {len(got)} ways (cached)", flush=True)
            ways.update(got)
            continue
        buffer_m = 200 if r["kind"] == "highway" else ROAD_BUFFER_M
        poly = thin(r["points"], 250.0)
        chunks = [poly[i:i + CHUNK_POINTS + 1] for i in range(0, len(poly) - 1, CHUNK_POINTS)]
        print(f"-> roads around {rid} ({len(poly)} query points, {len(chunks)} chunks, {buffer_m} m)", flush=True)
        got = {}
        for n, chunk in enumerate(chunks, 1):
            around = ",".join(f"{lat},{lon}" for lat, lon in chunk)
            q = (f'[out:json][timeout:120];way[highway~"^({ROAD_TYPES})$"]'
                 f'(around:{buffer_m},{around});out geom;')
            js = overpass(q)
            for el in js.get("elements", []):
                geom = el.get("geometry")
                if el.get("type") == "way" and geom and len(geom) >= 2:
                    got[el["id"]] = [(round(g["lat"], 6), round(g["lon"], 6)) for g in geom]
            print(f"   chunk {n}/{len(chunks)}: {len(got)} ways so far", flush=True)
            time.sleep(2.0)
        with open(cache, "w") as f:
            json.dump(got, f)
        ways.update(got)
    return list(ways.values())


def fetch_structures(routes):
    """Bridges, viaducts and tunnels along the routes: there the road is not at terrain
    height, so the detector skips the altitude check."""
    cache = os.path.join(OUT, "_structures_cache.json")
    done = {}
    if os.path.exists(cache):
        with open(cache) as f:
            done = json.load(f)
    ways = {}
    for rid, r in routes.items():
        if rid in done:
            print(f"-> bridges/tunnels around {rid}: {len(done[rid])} (cached)", flush=True)
            for k, v in done[rid].items():
                ways[k] = v
            continue
        poly = thin(r["points"], 250.0)
        chunks = [poly[i:i + CHUNK_POINTS + 1] for i in range(0, len(poly) - 1, CHUNK_POINTS)]
        got = {}
        for chunk in chunks:
            around = ",".join(f"{lat},{lon}" for lat, lon in chunk)
            q = (f'[out:json][timeout:120];(way[highway][bridge](around:100,{around});'
                 f'way[highway][tunnel](around:100,{around}););out geom;')
            for el in overpass(q).get("elements", []):
                geom = el.get("geometry")
                if el.get("type") == "way" and geom and len(geom) >= 2:
                    got[str(el["id"])] = [(round(g["lat"], 6), round(g["lon"], 6)) for g in geom]
            time.sleep(2.0)
        print(f"-> bridges/tunnels around {rid}: {len(got)}", flush=True)
        done[rid] = got
        with open(cache, "w") as f:
            json.dump(done, f)
        ways.update(got)
    return list(ways.values())


def fetch_elevation(routes):
    """Terrain grid, but only cells within DEM_CORRIDOR_M of a route (Open-Meteo counts
    every coordinate against its free limits). Cells outside the corridor stay null.
    Progress is saved after every batch, so a re-run resumes."""
    lats = [p[0] for r in routes.values() for p in r["points"]]
    lons = [p[1] for r in routes.values() for p in r["points"]]
    lat0, lat1 = min(lats) - DEM_MARGIN_DEG, max(lats) + DEM_MARGIN_DEG
    lon0, lon1 = min(lons) - DEM_MARGIN_DEG, max(lons) + DEM_MARGIN_DEG
    rows = int(math.ceil((lat1 - lat0) / DEM_STEP_DEG)) + 1
    cols = int(math.ceil((lon1 - lon0) / DEM_STEP_DEG)) + 1

    # mark grid cells near any route (route points thinned to ~500 m, corridor radius in cells)
    near = set()
    rad = int(math.ceil(DEM_CORRIDOR_M / 111000.0 / DEM_STEP_DEG)) + 1
    for r in routes.values():
        for lat, lon in thin(r["points"], 500.0):
            ci, cj = int((lat - lat0) / DEM_STEP_DEG), int((lon - lon0) / DEM_STEP_DEG)
            for i in range(max(0, ci - rad), min(rows, ci + rad + 1)):
                for j in range(max(0, cj - rad), min(cols, cj + rad + 1)):
                    if haversine((lat, lon), (lat0 + i * DEM_STEP_DEG, lon0 + j * DEM_STEP_DEG)) <= DEM_CORRIDOR_M:
                        near.add(i * cols + j)
    wanted = sorted(near)

    partial_path = os.path.join(OUT, "_elevation_partial.json")
    done = {}
    if os.path.exists(partial_path):
        with open(partial_path) as f:
            done = {int(k): v for k, v in json.load(f).items()}
    todo = [k for k in wanted if k not in done]
    print(f"-> elevation: {len(wanted)} grid points near the routes "
          f"({len(done)} already fetched, {len(todo)} to go, ~{ELEV_BATCH} per request)", flush=True)

    for n in range(0, len(todo), ELEV_BATCH):
        batch = todo[n:n + ELEV_BATCH]
        url = ("https://api.open-meteo.com/v1/elevation?"
               f"latitude={','.join(f'{lat0 + (k // cols) * DEM_STEP_DEG:.5f}' for k in batch)}"
               f"&longitude={','.join(f'{lon0 + (k % cols) * DEM_STEP_DEG:.5f}' for k in batch)}")
        for attempt in range(8):
            try:
                req = urllib.request.Request(url, headers=UA)
                with urllib.request.urlopen(req, timeout=60) as r:
                    elev = json.loads(r.read().decode())["elevation"]
                break
            except urllib.error.HTTPError as exc:
                wait = 65 if exc.code == 429 else 10
                print(f"   ! HTTP {exc.code} - waiting {wait}s", flush=True)
                time.sleep(wait)
            except Exception as exc:
                print(f"   ! {exc} - waiting 10s", flush=True)
                time.sleep(10)
        else:
            sys.exit("elevation service keeps refusing (daily limit?) - run again later; progress is saved")
        for k, e in zip(batch, elev):
            done[k] = round(float(e), 1)
        with open(partial_path, "w") as f:
            json.dump(done, f)
        print(f"   {len(done)}/{len(wanted)}", flush=True)
        time.sleep(ELEV_PAUSE_S)

    z = [done.get(k) for k in range(rows * cols)]
    return {"lat0": lat0, "lon0": lon0, "step": DEM_STEP_DEG, "rows": rows, "cols": cols, "z": z}


def main():
    os.makedirs(OUT, exist_ok=True)
    routes_path = os.path.join(OUT, "routes.json")
    if os.path.exists(routes_path):                 # be gentle with the public OSRM server
        with open(routes_path) as f:
            routes = json.load(f)
        print(f"-> routes: {len(routes)} (cached, delete data/world/routes.json to refetch)", flush=True)
    else:
        routes = fetch_routes()
        with open(routes_path, "w") as f:
            json.dump(routes, f)
    roads = fetch_roads(routes)
    with open(os.path.join(OUT, "roads.json"), "w") as f:
        json.dump(roads, f, separators=(",", ":"))
    structures = fetch_structures(routes)
    with open(os.path.join(OUT, "structures.json"), "w") as f:
        json.dump(structures, f, separators=(",", ":"))
    elev_path = os.path.join(OUT, "elevation.json")
    if os.path.exists(elev_path):
        print("-> elevation: already have elevation.json (delete it to refetch)", flush=True)
    else:
        elev = fetch_elevation(routes)
        with open(elev_path, "w") as f:
            json.dump(elev, f, separators=(",", ":"))

    # towers along the real routes, using the simulator's own (deterministic) placement
    sys.path.insert(0, os.path.join(ROOT, "simulator"))
    import shadowcheck_sim as sim
    rts = {rid: sim.Route(rid, {"name": r["name"], "kind": r["kind"], "points": [tuple(p) for p in r["points"]]})
           for rid, r in routes.items()}
    sim.write_towers(sim.build_towers(rts), os.path.join(OUT, "towers.csv"))

    os.makedirs(DETECTOR_WORLD, exist_ok=True)
    for name in ("roads.json", "structures.json", "elevation.json", "towers.csv"):
        shutil.copy(os.path.join(OUT, name), os.path.join(DETECTOR_WORLD, name))
    sizes = {n: os.path.getsize(os.path.join(OUT, n)) // 1024 for n in os.listdir(OUT)}
    print(f"\ndone -> {OUT} {sizes} KB; copied roads/elevation/towers to {DETECTOR_WORLD}")


if __name__ == "__main__":
    main()
