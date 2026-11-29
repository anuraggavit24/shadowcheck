#!/usr/bin/env python3
"""
comma2k19 -> ShadowCheck telemetry (JSON Lines).

Dataset: https://github.com/commaai/comma2k19  (MIT licence; ~100 GB in 10 chunks, plus a 1-minute
example segment in the repo under Example_1/). 33 h of real highway commute (Toyota RAV4 + Honda Civic).

What the dataset gives us, and how it maps:

  ShadowCheck field          comma2k19 source                                   notes
  -------------------------  -------------------------------------------------  ---------------------------
  gps.lat/lon/alt_m          GNSS/live_gnss_ublox (u-blox M8, 10 Hz)              real receiver fix
  gps.speed_kmh/heading_deg  live_gnss_ublox speed (m/s) / bearing (deg)
  gps.cn0_dbhz, gps.sats     GNSS/raw_gnss_ublox: mean C/N0 of tracked satellites, satellite count
  gps.const                  raw_gnss_ublox per constellation (GPS / GLONASS / ...): mean C/N0, count
  gps.solutions.RX2          GNSS/live_gnss_qcom (phone chipset, 2nd receiver)    time-aligned to the u-blox fix
  can.wheel_speed_kmh        CAN/wheel_speed (mean of the four wheels)            real CAN
  can.odometer_km            DERIVED: wheel speed integrated over time            labelled in the profile
  imu.yaw_rate_dps           IMU/gyro z axis ([forward, right, down] frame)       mean over the last second
  imu.accel_long_ms2         IMU/accelerometer x axis                             mean over the last second

  absent: rpm, fuel, tyres, cell, ignition, hdop (the processed logs do not carry them)

Usage:
    python tools/realdata/comma2k19.py --src <folder with segments> --out data/real/comma.jsonl
    (the folder can be Example_1, one chunk, or several; segments of one route are joined in order)

On Windows the dataset's folder names contain "|" which NTFS forbids; comma's own
utils/unzip_msft_fs.py replaces it with "_". Both spellings are handled here.
"""
import argparse
import os
import re
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common as C  # noqa: E402

ABSENT = ["rpm", "fuel", "tyres", "cell", "ignition", "hdop"]


def nmea_constellation(prn):
    """laika / NMEA satellite id -> constellation."""
    p = int(prn)
    if 1 <= p <= 32:
        return "GPS"
    if 33 <= p <= 64 or 120 <= p <= 158:
        return "SBAS"
    if 65 <= p <= 96:
        return "GLO"
    if 193 <= p <= 202:
        return "QZS"
    if 201 <= p <= 263 or 401 <= p <= 437:
        return "BDS"
    if 301 <= p <= 336:
        return "GAL"
    return "OTHER"


def load(seg, name):
    d = os.path.join(seg, "processed_log", name)
    return np.load(os.path.join(d, "t")), np.load(os.path.join(d, "value"))


def find_segments(src):
    """-> {route_key: [segment dirs sorted by number]}"""
    routes = {}
    for root, dirs, _files in os.walk(src):
        if "processed_log" in dirs and os.path.isdir(os.path.join(root, "processed_log", "GNSS")):
            seg_no = os.path.basename(root)
            route = os.path.basename(os.path.dirname(root))
            if not seg_no.isdigit():
                continue
            routes.setdefault(route, []).append((int(seg_no), root))
    return {r: [p for _, p in sorted(v)] for r, v in routes.items()}


def window_mean(t, v, t0, t1):
    i, j = np.searchsorted(t, t0), np.searchsorted(t, t1)
    if j <= i:
        return None
    return float(np.mean(v[i:j], axis=0)) if v.ndim == 1 else np.mean(v[i:j], axis=0)


def convert_segment(seg):
    """-> list of per-second records (dicts with boot time 'tb')."""
    tg, g = load(seg, "GNSS/live_gnss_ublox")
    tw, w = load(seg, "CAN/wheel_speed")
    ty, gy = load(seg, "IMU/gyro")
    ta, ac = load(seg, "IMU/accelerometer")
    try:
        tr, raw = load(seg, "GNSS/raw_gnss_ublox")
    except FileNotFoundError:
        tr, raw = np.zeros(0), np.zeros((0, 10))
    try:
        tq, q = load(seg, "GNSS/live_gnss_qcom")
    except FileNotFoundError:
        tq, q = np.zeros(0), np.zeros((0, 6))
    if len(tg) == 0 or len(tw) == 0:
        return []
    start = max(tg[0], tw[0], ty[0]) + 1.0
    end = min(tg[-1], tw[-1], ty[-1])
    recs = []
    # boot -> UTC offset from the receiver's own timestamps (column 3 is UTC milliseconds)
    off_ms = float(np.median(g[:, 3] - tg * 1000.0))
    for tb in np.arange(np.ceil(start), end, 1.0):
        r = {"tb": float(tb)}
        i = int(np.argmin(np.abs(tg - tb)))
        r["fix"] = abs(tg[i] - tb) <= 0.15 and np.isfinite(g[i, 0])
        if r["fix"]:
            lat, lon, spd, utc, alt, brg = (float(x) for x in g[i])
            r.update(lat=lat, lon=lon, kmh=max(0.0, spd * 3.6), utc_ms=utc, alt=alt, hdg=brg % 360.0)
        else:
            r["utc_ms"] = tb * 1000.0 + off_ms
        wv = window_mean(tw, w, tb - 0.05, tb + 0.05)
        r["wheel_kmh"] = None if wv is None else float(np.mean(wv)) * 3.6
        gz = window_mean(ty, gy[:, 2], tb - 1.0, tb)
        r["yaw_dps"] = None if gz is None else float(np.degrees(gz))
        ax = window_mean(ta, ac[:, 0], tb - 1.0, tb)
        r["accel"] = ax
        # raw measurements of the epoch closest to tb: per-satellite C/N0 (column 8)
        if len(tr):
            k = int(np.argmin(np.abs(tr - tb)))
            if abs(tr[k] - tb) <= 0.15:
                ep = raw[np.abs(tr - tr[k]) < 1e-6]
                per = {}
                for row in ep:
                    if raw.shape[1] > 8 and np.isfinite(row[8]) and row[8] >= 15:
                        per.setdefault(nmea_constellation(row[0]), []).append(float(row[8]))
                if per:
                    allc = [c for v in per.values() for c in v]
                    r["cn0"] = sum(allc) / len(allc)
                    r["sats"] = len(allc)
                    r["const"] = {k2: {"cn0": round(sum(v) / len(v), 1), "tracked": len(v)}
                                  for k2, v in per.items() if k2 in ("GPS", "GLO", "GAL", "BDS", "QZS")}
        # second receiver (phone chipset, ~0.5 Hz): project its last fix forward to this UTC time
        if r["fix"] and len(tq):
            k = int(np.argmin(np.abs(q[:, 3] - r["utc_ms"])))
            age = (r["utc_ms"] - q[k, 3]) / 1000.0
            if abs(age) <= 2.5 and np.isfinite(q[k, 0]):
                qlat, qlon = float(q[k, 0]), float(q[k, 1])
                d = float(q[k, 2]) * age
                if abs(d) > 0.0:
                    qlat, qlon = project(qlat, qlon, float(q[k, 5]), d)
                r["rx2"] = (qlat, qlon)
        recs.append(r)
    return recs


def project(lat, lon, brg, dist):
    b = np.radians(brg)
    dlat = dist * np.cos(b) / C.EARTH_R
    dlon = dist * np.sin(b) / (C.EARTH_R * np.cos(np.radians(lat)))
    return lat + float(np.degrees(dlat)), lon + float(np.degrees(dlon))


def build(src, vid_prefix="C2K"):
    routes = find_segments(src)
    out = []
    for n, (route, segs) in enumerate(sorted(routes.items())):
        dongle = re.split(r"[|_]", route)[0][:6]
        vid = f"{vid_prefix}_{dongle}_{n}"
        recs = []
        for s in segs:
            recs += convert_segment(s)
        if not recs:
            continue
        # installation calibration: confirm the gyro and accelerometer signs against clean driving
        times = [r["tb"] for r in recs]
        corr, ncorr = C.heading_rate_corr(times, [r["yaw_dps"] for r in recs],
                                          [r.get("hdg") for r in recs], [r.get("kmh") for r in recs])
        yaw_sign = -1.0 if corr < -0.3 else 1.0
        odo = C.Odometer()
        msgs = []
        for seq, r in enumerate(recs, start=1):
            if r["fix"]:
                gps = {"fix": True, "lat": round(r["lat"], 7), "lon": round(r["lon"], 7),
                       "speed_kmh": round(r["kmh"], 2), "heading_deg": round(r["hdg"], 2),
                       "alt_m": round(r["alt"], 1)}
                if "cn0" in r:
                    gps["cn0_dbhz"] = round(r["cn0"], 1)
                    gps["sats"] = int(r["sats"])
                    gps["const"] = r["const"]
                if "rx2" in r:
                    gps["solutions"] = {"RX2": {"lat": round(r["rx2"][0], 7), "lon": round(r["rx2"][1], 7)}}
            else:
                gps = {"fix": False}
            wheel = r["wheel_kmh"] if r["wheel_kmh"] is not None else 0.0
            can = {"wheel_speed_kmh": round(wheel, 2), "odometer_km": odo.step(r["tb"], wheel)}
            imu = {"yaw_rate_dps": round(yaw_sign * (r["yaw_dps"] or 0.0), 3)}
            if r["accel"] is not None:
                imu["accel_long_ms2"] = round(r["accel"], 3)
            msgs.append(C.make_msg(vid, seq, r["utc_ms"], gps, can=can, imu=imu, route_id=route[:32],
                                   truth={"kind": "clean"}))
        out.append((vid, route, len(segs), corr, ncorr, yaw_sign, msgs))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--src", required=True, help="folder containing comma2k19 segments")
    ap.add_argument("--out", required=True, help="output .jsonl")
    a = ap.parse_args()
    built = build(a.src)
    if not built:
        sys.exit(f"no comma2k19 segments (folders with processed_log/GNSS) found under {a.src}")
    allmsgs = []
    routes = []
    for vid, route, nseg, corr, ncorr, sign, msgs in built:
        allmsgs += msgs
        routes.append({"vehicle_id": vid, "route": route, "segments": nseg, "seconds": len(msgs),
                       "gyro_vs_gps_heading_corr": round(corr, 3), "corr_samples": ncorr,
                       "gyro_sign_applied": sign})
        print(f"{vid}: {route}  {nseg} segment(s), {len(msgs)} s, gyro/GPS-heading corr {corr:+.2f} "
              f"(n={ncorr}) -> sign {sign:+.0f}")
    allmsgs.sort(key=lambda m: m["ts"])
    profile = {"dataset": "comma2k19", "url": "https://github.com/commaai/comma2k19", "licence": "MIT",
               "absent": ABSENT, "rate_hz": 1,
               "derived": {"can.odometer_km": "integrated CAN wheel speed (trapezoid)"},
               "sources": {"gps": "live_gnss_ublox", "gps.solutions.RX2": "live_gnss_qcom",
                           "can.wheel_speed_kmh": "CAN wheel_speed mean of 4",
                           "imu": "IMU gyro z / accelerometer x, mean over last second",
                           "gps.cn0_dbhz": "mean C/N0 of tracked satellites (raw_gnss_ublox)"},
               "routes": routes}
    n = C.write_jsonl(a.out, profile, allmsgs)
    print(f"wrote {n} messages -> {a.out}")


if __name__ == "__main__":
    main()
