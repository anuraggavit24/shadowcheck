"""
Real-world reference data for the detector: road network (map matching) and terrain
elevation (altitude check). Both are optional - if the files are missing the
corresponding checks are simply skipped.
"""

import json
import math
import os

EARTH_R = 6371000.0


class Dem:
    """Regular lat/lon elevation grid with bilinear interpolation."""

    def __init__(self, d):
        self.lat0, self.lon0, self.step = d["lat0"], d["lon0"], d["step"]
        self.rows, self.cols, self.z = d["rows"], d["cols"], d["z"]

    @classmethod
    def load(cls, path):
        if not path or not os.path.exists(path):
            return None
        with open(path) as f:
            return cls(json.load(f))

    def at(self, lat, lon):
        fi = (lat - self.lat0) / self.step
        fj = (lon - self.lon0) / self.step
        if not (0 <= fi < self.rows - 1 and 0 <= fj < self.cols - 1):
            return None
        i, j = int(fi), int(fj)
        di, dj = fi - i, fj - j
        z = self.z
        c = self.cols
        corners = (z[i * c + j], z[i * c + j + 1], z[(i + 1) * c + j], z[(i + 1) * c + j + 1])
        if any(v is None for v in corners):       # outside the fetched corridor
            return None
        a = z[i * c + j] * (1 - dj) + z[i * c + j + 1] * dj
        b = z[(i + 1) * c + j] * (1 - dj) + z[(i + 1) * c + j + 1] * dj
        return a * (1 - di) + b * di


class RoadIndex:
    """Nearest-road distance via a uniform grid of road segments."""

    CELL_DEG = 0.002   # ~220 m

    def __init__(self, ways):
        self.cells = {}
        self.segs = []
        for way in ways:
            for k in range(1, len(way)):
                a, b = tuple(way[k - 1]), tuple(way[k])
                idx = len(self.segs)
                self.segs.append((a, b))
                for cell in self._cells_for(a, b):
                    self.cells.setdefault(cell, []).append(idx)

    @classmethod
    def load(cls, path):
        if not path or not os.path.exists(path):
            return None
        with open(path) as f:
            return cls(json.load(f))

    def _cell(self, lat, lon):
        return int(math.floor(lat / self.CELL_DEG)), int(math.floor(lon / self.CELL_DEG))

    def _cells_for(self, a, b):
        i0, j0 = self._cell(*a)
        i1, j1 = self._cell(*b)
        for i in range(min(i0, i1), max(i0, i1) + 1):
            for j in range(min(j0, j1), max(j0, j1) + 1):
                yield (i, j)

    def distance(self, lat, lon, max_m=300.0):
        """Distance in metres to the nearest road segment (capped at max_m)."""
        ci, cj = self._cell(lat, lon)
        kx = math.cos(math.radians(lat)) * EARTH_R * math.pi / 180.0
        ky = EARTH_R * math.pi / 180.0
        best = max_m
        seen = set()
        for i in range(ci - 1, ci + 2):
            for j in range(cj - 1, cj + 2):
                for idx in self.cells.get((i, j), ()):
                    if idx in seen:
                        continue
                    seen.add(idx)
                    (alat, alon), (blat, blon) = self.segs[idx]
                    ax, ay = (alon - lon) * kx, (alat - lat) * ky
                    bx, by = (blon - lon) * kx, (blat - lat) * ky
                    dx, dy = bx - ax, by - ay
                    L = dx * dx + dy * dy
                    t = 0.0 if L == 0 else max(0.0, min(1.0, -(ax * dx + ay * dy) / L))
                    px, py = ax + t * dx, ay + t * dy
                    d = math.hypot(px, py)
                    if d < best:
                        best = d
        return best


def find_world_dir(here):
    """Where the world files are. WORLD_DIR wins; then <component>/world if it holds towers.csv (local
    runs after fetch_world); then the repo/image copy at ../../data/world. Docker used to fall through to
    an empty world/ folder plus a stale towers.csv, so the detector ran without roads or terrain and with
    different tower positions from the simulator."""
    env = os.getenv("WORLD_DIR")
    if env:
        return env
    for cand in (os.path.join(here, "world"), os.path.join(here, "..", "..", "data", "world"),
                 os.path.join(here, "..", "detector", "world")):
        if os.path.exists(os.path.join(cand, "towers.csv")):
            return os.path.normpath(cand)
    return os.path.join(here, "world")
