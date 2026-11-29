#!/usr/bin/env python3
"""
Oligeri et al. (HBKU, Doha) -> ShadowCheck telemetry (JSON Lines).

Dataset: https://github.com/cri-lab-hbku/gps-spoofing-detection-cellular  (Data.zip, GPL-3.0)
Papers: Oligeri, Sciancalepore, Ibrahim, Di Pietro, "Drive Me Not: GPS Spoofing Detection via Cellular
Network", ACM WiSec 2019; "GPS spoofing detection via crowd-sourced information for connected vehicles",
Computer Networks 216 (2022) 109230, doi:10.1016/j.comnet.2022.109230.

An Android phone in a car in Doha logs, every sampling period, its GPS position, Android's network
position (in some traces) and every cell it hears (serving + neighbours: CID, LAC, MCC, MNC, dBm).
CellsDatabase.csv (OpenCelliD-style) gives tower positions and ranges. The spoofing in the papers was
emulated on top of these clean traces, so here they are CLEAN driving; attacks are injected by
tools/replay_real.py.

  ShadowCheck field          source                                               notes
  -------------------------  ---------------------------------------------------  -----------------------
  gps.lat/lon                GPS_lat / GPS_long                                    1 Hz (first epoch per s)
  gps.speed_kmh/heading_deg  DERIVED from consecutive GPS positions                labelled in the profile
  net                        Android network position (Network_lat/long) if the   independent of GNSS
                             trace has it, else the signal-weighted centroid of
                             the heard cells found in CellsDatabase.csv
  absent                     wheel, odo, gyro, accel, rpm, fuel, tyres, cell, cn0, ignition, hdop

The cell check (serving tower range) is not used: the detector's tower model is the simulator's, and the
OpenCelliD ranges here are not calibrated. Cells reach the detector only through the network position.

Usage:
    python tools/realdata/oligeri.py --data <unzipped Data folder> --out data/real/oligeri.jsonl
"""
import argparse
import csv
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common as C  # noqa: E402

ABSENT = ["wheel", "odo", "gyro", "accel", "rpm", "fuel", "tyres", "cell", "cn0", "ignition", "hdop"]
TRACES = ["hbkuhome.csv", "duhail-8.csv", "home-duhail.csv", "home-ceid.csv", "ceid-hbku.csv",
          "trace1.csv", "trace2.csv", "trace3.csv", "trace4.csv", "trace5.csv", "trace6.csv",
          "trace7.csv", "trace8.csv"]


def load_cells(path):
    cells = {}
    with open(path, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            try:
                key = (int(r["mcc"]), int(r["net"]), int(r["area"]), int(r["cell"]))
                cells[key] = (float(r["lat"]), float(r["lon"]), float(r["range"] or 1000))
            except (ValueError, KeyError):
                continue
    return cells


def cell_centroid(rows, cells):
    """Signal-weighted centroid of the heard cells that are in the database -> (lat, lon, acc_m) or None."""
    pts = []
    for r in rows:
        try:
            key = (int(r["MCC"]), int(r["MNC"]), int(r["LAC"]), int(r["CID"]))
            dbm = float(r["dBm"])
        except (ValueError, KeyError):
            continue
        if key in cells:
            lat, lon, rng = cells[key]
            pts.append((lat, lon, rng, 10 ** (dbm / 20.0)))
    if not pts:
        return None
    w = sum(p[3] for p in pts)
    lat = sum(p[0] * p[3] for p in pts) / w
    lon = sum(p[1] * p[3] for p in pts) / w
    # accuracy: the smallest coverage radius among the heard cells, at least 500 m
    acc = max(500.0, min(p[2] for p in pts))
    return lat, lon, acc


def convert(path, cells, vid):
    epochs = {}
    with open(path, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            try:
                t = int(r["Time"])
            except (ValueError, KeyError):
                continue
            epochs.setdefault(t, []).append(r)
    per_sec = {}
    for t in sorted(epochs):
        per_sec.setdefault(t // 1000, (t, epochs[t]))          # first epoch of each second
    msgs, prev = [], None
    src_count = {"android_nlp": 0, "cell_db": 0, "none": 0}
    for seq, s in enumerate(sorted(per_sec), start=1):
        t, rows = per_sec[s]
        r0 = rows[0]
        lat, lon = float(r0["GPS_lat"]), float(r0["GPS_long"])
        if lat == 0.0 and lon == 0.0:
            gps = {"fix": False}
        else:
            spd, hdg = 0.0, (prev[3] if prev else 0.0)
            if prev and 0 < t - prev[0] <= 5000:
                d = C.haversine(prev[1], prev[2], lat, lon)
                spd = d / ((t - prev[0]) / 1000.0) * 3.6
                if d > 1.0:
                    hdg = C.bearing(prev[1], prev[2], lat, lon)
            gps = {"fix": True, "lat": round(lat, 7), "lon": round(lon, 7), "speed_kmh": round(min(spd, 300.0), 2),
                   "heading_deg": round(hdg % 360.0, 2)}
            prev = (t, lat, lon, hdg)
        nlat, nlon = float(r0["Network_lat"] or 0), float(r0["Network_long"] or 0)
        net = None
        if nlat != 0.0 or nlon != 0.0:
            net = {"lat": round(nlat, 7), "lon": round(nlon, 7), "acc_m": 1000.0, "ts": t, "src": "android_nlp"}
            src_count["android_nlp"] += 1
        else:
            c = cell_centroid(rows, cells)
            if c:
                net = {"lat": round(c[0], 7), "lon": round(c[1], 7), "acc_m": round(c[2]), "ts": t, "src": "cell_db"}
                src_count["cell_db"] += 1
            else:
                src_count["none"] += 1
        msgs.append(C.make_msg(vid, seq, t, gps, net=net, truth={"kind": "clean"}))
    return msgs, src_count


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", required=True, help="folder with the unzipped Data.zip (trace*.csv, CellsDatabase.csv)")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    cells = load_cells(os.path.join(a.data, "CellsDatabase.csv"))
    allm, info = [], []
    for i, name in enumerate(TRACES):
        p = os.path.join(a.data, name)
        if not os.path.exists(p):
            continue
        vid = f"OLIG_{os.path.splitext(name)[0].replace('-', '_')[:20]}"
        msgs, src = convert(p, cells, vid)
        # traces were recorded on different days: shift none, vehicles are separate anyway
        allm += msgs
        dur = (msgs[-1]["ts"] - msgs[0]["ts"]) / 1000.0 if msgs else 0
        info.append({"vehicle_id": vid, "trace": name, "seconds": len(msgs), "span_s": round(dur), "net_source": src})
        print(f"{vid:<24} {len(msgs):5d} s  network position from {src}")
    profile = {"dataset": "Oligeri et al. 2019/2022 (HBKU)",
               "url": "https://github.com/cri-lab-hbku/gps-spoofing-detection-cellular", "licence": "GPL-3.0",
               "absent": ABSENT, "rate_hz": 1,
               "derived": {"gps.speed_kmh": "from consecutive GPS positions", "gps.heading_deg": "same",
                           "net (cell_db)": "signal-weighted centroid of heard cells in CellsDatabase.csv"},
               "traces": info}
    n = C.write_jsonl(a.out, profile, sorted(allm, key=lambda m: (m["vehicle_id"], m["ts"])))
    print(f"wrote {n} messages -> {a.out}")


if __name__ == "__main__":
    main()
