"""
Cell radio model shared by the detector modules (same constants as the simulator).

Each tower has its own transmit power, derived from its id (so no data-file change is needed);
its coverage circle scales with that power. RSSI -> distance uses the path-loss model
    rssi = P0 + power - N10 * log10(d / D0)
The constants must be calibrated per network in a real deployment; real shadowing (6-8 dB in a
city) makes single-tower distances much rougher than in the simulator (3 dB slow + 1 dB fast).
"""
import hashlib
import math

PL_P0_DBM, PL_N10, PL_D0_M = -55.0, 25.0, 50.0


def tower_power_db(tower_id):
    return int(hashlib.md5(str(tower_id).encode()).hexdigest()[:8], 16) % 13 - 6


def range_scale(tower_id):
    """Coverage radius multiplier for this tower's power (0 dB = the nominal range)."""
    return 10 ** (tower_power_db(tower_id) / PL_N10)


def rssi_to_m(rssi_dbm, tower_id):
    return PL_D0_M * 10 ** ((PL_P0_DBM + tower_power_db(tower_id) - float(rssi_dbm)) / PL_N10)


def local_xy(lat0, lon0):
    kx = math.cos(math.radians(lat0)) * 6371000.0 * math.pi / 180.0
    ky = 6371000.0 * math.pi / 180.0
    return (lambda lat, lon: ((lon - lon0) * kx, (lat - lat0) * ky),
            lambda x, y: (lat0 + y / ky, lon0 + x / kx))


def trilaterate(points):
    """points: [(lat, lon, dist_m)] for 3+ towers -> (lat, lon, rms_residual_m) or None.
    Damped weighted least squares on |p - tower_i| = d_i (weights 1/d_i^2: near towers are more precise).
    Returns None when the geometry is degenerate (towers nearly in a line) and the solution runs away:
    a cell fix outside every tower's range says nothing about where the car is."""
    if len(points) < 3:
        return None
    lat0 = sum(p[0] for p in points) / len(points)
    lon0 = sum(p[1] for p in points) / len(points)
    to_xy, to_ll = local_xy(lat0, lon0)
    pts = [(*to_xy(la, lo), max(d, 30.0)) for la, lo, d in points]
    wsum = sum(1 / d for _, _, d in pts)
    x = sum(px / d for px, _, d in pts) / wsum
    y = sum(py / d for _, py, d in pts) / wsum
    for _ in range(15):
        a11 = a12 = a22 = b1 = b2 = 0.0
        for px, py, d in pts:
            rx, ry = x - px, y - py
            r = math.hypot(rx, ry) or 1e-6
            w = 1.0 / (d * d)
            e = r - d
            jx, jy = rx / r, ry / r
            a11 += w * jx * jx
            a12 += w * jx * jy
            a22 += w * jy * jy
            b1 += w * jx * e
            b2 += w * jy * e
        lam = 1e-3 * (a11 + a22)             # Levenberg-Marquardt damping for near-collinear towers
        a11, a22 = a11 + lam, a22 + lam
        det = a11 * a22 - a12 * a12
        if abs(det) < 1e-18:
            break
        dx = (a22 * b1 - a12 * b2) / det
        dy = (a11 * b2 - a12 * b1) / det
        step = math.hypot(dx, dy)
        if step > 300.0:                      # trust region: no single step longer than 300 m
            dx, dy = dx * 300.0 / step, dy * 300.0 / step
        x, y = x - dx, y - dy
        if math.hypot(dx, dy) < 0.5:
            break
    rms = math.sqrt(sum((math.hypot(x - px, y - py) - d) ** 2 for px, py, d in pts) / len(pts))
    # sanity: the fix must sit inside the measured ranges (with slack for fading), else reject
    if any(math.hypot(x - px, y - py) > 2.0 * d + 500.0 for px, py, d in pts):
        return None
    la, lo = to_ll(x, y)
    return la, lo, rms
