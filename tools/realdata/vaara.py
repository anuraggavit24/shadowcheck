#!/usr/bin/env python3
"""
VAARA (University of Vaasa, Jammertest 2024) -> ShadowCheck telemetry (JSON Lines).

Dataset: https://github.com/UniVaasaDigiEco/VAARA  (real, over-the-air jamming, spoofing and meaconing
at Jammertest 2024, Bleik, Norway; test windows in Jammertest_metadata.json). Paper: Yliaho et al.,
"Data-Driven Analysis of PNT Resilience: Insights and Lessons from Jammertest 2024 Vehicular Data",
IEEE/ION PLANS 2025, doi:10.1109/PLANS61210.2025.11028414.

This adapter reads the Android phones' GnssLogger files (gnss_log_*.txt or .txt.xz) that were in the
test car. Mapping:

  ShadowCheck field          GnssLogger source                                   notes
  -------------------------  --------------------------------------------------  -------------------------
  gps.*                      Fix rows, provider "GPS" (the chipset's own fix)     FLP (fused) is NOT used
  gps.cn0_dbhz / gps.sats    Status rows: mean C/N0 of tracked L1-band signals,   per second
                             number of satellites used in the fix
  gps.const                  Status rows per constellation: mean C/N0, tracked,
                             used in fix                                          for cross-constellation checks
  gps.agc_db / gps.agc       Agc rows (AgcDb) per band; agc_db = GPS L1           for jamming / spoofing power
  net                        Fix rows, provider "NLP" (Android network location:  independent of GNSS
                             cell + Wi-Fi), with its own accuracy and timestamp
  imu.yaw_rate_dps           UncalGyro minus drift, projected on the vertical     phone frame -> vehicle yaw
                             axis taken from the accelerometer (gravity)

  absent: wheel, odo, rpm, fuel, tyres, cell, ignition, hdop, accel (no CAN bus in this dataset)

Ground truth: the Jammertest test windows (start/end UTC, test id). Test ids 1.x = jamming,
2.x = spoofing, 3.x = meaconing, 0.x = no test / ad hoc. A window means the transmitter was scheduled
on - not that every fix inside it was affected (power, distance and terrain vary).

Usage:
    python tools/realdata/vaara.py --log <gnss_log_....txt.xz> --meta <Jammertest_metadata.json> \
        --out data/real/vaara_<name>.jsonl [--vid VAARA_m1]
"""
import argparse
import json
import math
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common as C  # noqa: E402

# "gyro": the phone's gyro is recorded (imu.yaw_rate_dps) but profiled as absent. A phone in a holder is
# not a vehicle-fixed gyro (it shifts, and its vertical axis is estimated from gravity), and with no wheel
# odometer the detector would use it for nothing except the gyro-fault maintenance check - which then
# raises false "gyro_fault" tickets (2 long episodes in 13 h before this was set).
ABSENT = ["wheel", "odo", "gyro", "rpm", "fuel", "tyres", "cell", "ignition", "hdop", "accel"]
CONST = {1: "GPS", 2: "SBAS", 3: "GLO", 4: "QZS", 5: "BDS", 6: "GAL", 7: "IRN"}


def band(const, freq_hz):
    """Name of the band for one signal; only L1-band signals feed the summary C/N0."""
    f = freq_hz / 1e6 if freq_hz else 0.0
    c = CONST.get(const, "OTHER")
    if 1570 < f < 1580:
        return c, "L1"
    if 1595 < f < 1610:
        return c, "L1"          # GLONASS G1
    if 1555 < f < 1565:
        return c, "L1"          # BeiDou B1I
    if 1170 < f < 1180:
        return c, "L5"
    if 1200 < f < 1230:
        return c, "L2"
    return c, f"{f:.0f}"


def load_windows(meta_path):
    if not meta_path:
        return []
    d = json.load(open(meta_path, encoding="utf-8"))
    wins = []
    for t in d.get("Tests", []):
        def ts(s):
            return datetime.strptime(s, "%Y-%m-%dT%H%M%S").replace(tzinfo=timezone.utc).timestamp()
        tid = str(t.get("test", ""))
        kind = {"1": "jamming", "2": "spoofing", "3": "meaconing"}.get(tid.split(".")[0], "none")
        wins.append((ts(t["start_utc"]), ts(t["end_utc"]), tid, kind, t.get("name", "")))
    return sorted(wins)


def truth_at(wins, t):
    for s, e, tid, kind, name in wins:
        if s <= t < e:
            return {"kind": kind, "test": tid, "name": name}
    return {"kind": "clean", "test": None}


def _f(x):
    try:
        v = float(x)
        return v if math.isfinite(v) else None
    except (TypeError, ValueError):
        return None


def parse(log_path):
    """Stream the GnssLogger file into per-second aggregates. Returns dict second -> record."""
    sec = {}
    last_t = None                                     # Status rows carry no time: use the last timed row
    g_lp = None                                       # low-passed accelerometer (gravity direction)
    status_epoch = []

    def rec(s):
        r = sec.get(s)
        if r is None:
            r = sec[s] = {"yaw": [], "agc": {}, "st": None}
        return r

    def flush_status():
        if not status_epoch or last_t is None:
            status_epoch.clear()
            return
        s = int(last_t // 1000)
        per = {}
        for const, svid, freq, cn0, used in status_epoch:
            c, b = band(const, freq)
            if b != "L1" or c in ("SBAS", "OTHER"):
                continue
            e = per.setdefault(c, {"cn0": [], "used": set(), "tracked": set()})
            if cn0 and cn0 > 0:
                e["cn0"].append(cn0)
                e["tracked"].add(svid)
            if used:
                e["used"].add(svid)
        rec(s)["st"] = per                            # last epoch of the second wins
        status_epoch.clear()

    with C.open_text(log_path) as f:
        for line in f:
            c0 = line[:3]
            if c0 == "Sta":
                p = line.rstrip("\n").split(",")
                if len(p) < 11:
                    continue
                idx = int(p[3]) if p[3].isdigit() else 0
                if idx == 0:
                    flush_status()
                status_epoch.append((int(p[4]) if p[4].lstrip("-").isdigit() else 0,
                                     int(p[5]) if p[5].lstrip("-").isdigit() else 0,
                                     _f(p[6]) or 0.0, _f(p[7]), p[10] == "1"))
                continue
            if c0 == "Unc" and line.startswith("UncalGyro"):
                p = line.split(",")
                t = _f(p[1])
                if t is None or g_lp is None:
                    continue
                last_t = t
                wx, wy, wz = (_f(p[3]) or 0.0) - (_f(p[6]) or 0.0), (_f(p[4]) or 0.0) - (_f(p[7]) or 0.0), \
                    (_f(p[5]) or 0.0) - (_f(p[8]) or 0.0)
                gx, gy, gz = g_lp
                n = math.sqrt(gx * gx + gy * gy + gz * gz) or 1.0
                # rotation about "up"; heading (clockwise from north) rate is minus that
                rec(int(t // 1000))["yaw"].append(-math.degrees((wx * gx + wy * gy + wz * gz) / n))
                continue
            if c0 == "Unc" and line.startswith("UncalAccel"):
                p = line.split(",")
                a = (_f(p[3]), _f(p[4]), _f(p[5]))
                if None in a:
                    continue
                g_lp = a if g_lp is None else tuple(0.995 * g + 0.005 * x for g, x in zip(g_lp, a))
                continue
            if c0 == "Fix":
                p = line.rstrip("\n").split(",")
                if len(p) < 9:
                    continue
                t = _f(p[8])
                if t is None:
                    continue
                last_t = t
                prov = p[1]
                lat, lon = _f(p[2]), _f(p[3])
                if lat is None or lon is None:
                    continue
                r = rec(int(t // 1000))
                if prov == "GPS":
                    r["fix"] = {"lat": lat, "lon": lon, "alt": _f(p[4]), "spd": _f(p[5]), "acc": _f(p[6]),
                                "brg": _f(p[7]), "t": t}
                elif prov == "NLP":
                    r["nlp"] = {"lat": lat, "lon": lon, "acc": _f(p[6]), "t": t}
                continue
            if c0 == "Agc":
                p = line.rstrip("\n").split(",")
                if len(p) < 14:
                    continue
                t = _f(p[1])
                agc, freq = _f(p[11]), _f(p[12])
                cst = int(p[13]) if p[13].strip().lstrip("-").isdigit() else 0
                if t is None or agc is None:
                    continue
                last_t = t
                c, b = band(cst, freq)
                rec(int(t // 1000))["agc"].setdefault(f"{c}_{b}", []).append(agc)
                continue
            if c0 == "Raw":
                p = line.split(",", 2)
                t = _f(p[1])
                if t is not None:
                    last_t = t
    flush_status()
    return sec


def build(sec, wins, vid):
    secs = sorted(sec)
    if not secs:
        return [], {}
    msgs = []
    last_nlp = None
    yaw_vals, hdgs, kmhs, times = [], [], [], []
    for s in secs:
        r = sec[s]
        yaw_vals.append(sum(r["yaw"]) / len(r["yaw"]) if r["yaw"] else None)
        fx = r.get("fix")
        hdgs.append(fx["brg"] if fx and fx["brg"] is not None else None)
        kmhs.append(fx["spd"] * 3.6 if fx and fx["spd"] is not None else None)
        times.append(float(s))
    corr, ncorr = C.heading_rate_corr(times, yaw_vals, hdgs, kmhs)
    sign = -1.0 if corr < -0.3 else 1.0
    for seq, s in enumerate(secs, start=1):
        r = sec[s]
        fx = r.get("fix")
        if fx:
            gps = {"fix": True, "lat": round(fx["lat"], 7), "lon": round(fx["lon"], 7),
                   "speed_kmh": round(max(0.0, (fx["spd"] or 0.0) * 3.6), 2),
                   "heading_deg": round((fx["brg"] or 0.0) % 360.0, 2)}
            if fx["alt"] is not None:
                gps["alt_m"] = round(fx["alt"], 1)
            if fx["acc"] is not None:
                gps["acc_m"] = round(fx["acc"], 1)
            ts_ms = fx["t"]
        else:
            gps = {"fix": False}
            ts_ms = s * 1000.0 + 500.0
        st = r.get("st")
        if st:
            allc = [c for e in st.values() for c in e["cn0"]]
            if allc and fx:
                gps["cn0_dbhz"] = round(sum(allc) / len(allc), 1)
                gps["sats"] = int(sum(len(e["used"]) for e in st.values()))
            gps["const"] = {c: {"cn0": round(sum(e["cn0"]) / len(e["cn0"]), 1) if e["cn0"] else None,
                                "tracked": len(e["tracked"]), "used": len(e["used"])} for c, e in st.items()}
        if r["agc"]:
            gps["agc"] = {k: round(sum(v) / len(v), 2) for k, v in r["agc"].items()}
            if "GPS_L1" in gps["agc"]:
                gps["agc_db"] = gps["agc"]["GPS_L1"]
        if r.get("nlp"):
            last_nlp = r["nlp"]
        net = None
        if last_nlp is not None and s * 1000.0 - last_nlp["t"] <= 60_000:
            net = {"lat": round(last_nlp["lat"], 7), "lon": round(last_nlp["lon"], 7),
                   "acc_m": round(last_nlp["acc"] or 5000.0, 1), "ts": int(last_nlp["t"]), "src": "android_nlp"}
        yaw = sum(r["yaw"]) / len(r["yaw"]) if r["yaw"] else None
        imu = {"yaw_rate_dps": round(sign * yaw, 3)} if yaw is not None else None
        msgs.append(C.make_msg(vid, seq, ts_ms, gps, imu=imu, net=net, truth=truth_at(wins, s + 0.5)))
    info = {"gyro_vs_gps_heading_corr": round(corr, 3), "corr_samples": ncorr, "gyro_sign_applied": sign}
    return msgs, info


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--log", required=True, help="GnssLogger gnss_log_*.txt or .txt.xz")
    ap.add_argument("--meta", help="Jammertest_metadata.json from the VAARA repo (ground-truth windows)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--vid", default=None, help="vehicle id (default: VAARA_<file stamp>)")
    a = ap.parse_args()
    stamp = os.path.basename(a.log).replace("gnss_log_", "").split(".")[0][-8:]
    vid = a.vid or f"VAARA_{stamp}"
    wins = load_windows(a.meta)
    print(f"parsing {a.log} ...")
    sec = parse(a.log)
    msgs, info = build(sec, wins, vid)
    kinds = {}
    for m in msgs:
        k = m["_truth"]["kind"]
        kinds[k] = kinds.get(k, 0) + 1
    profile = {"dataset": "VAARA (Jammertest 2024)", "url": "https://github.com/UniVaasaDigiEco/VAARA",
               "source_file": os.path.basename(a.log), "vehicle_id": vid, "absent": ABSENT, "rate_hz": 1,
               "derived": {"imu.yaw_rate_dps": "phone gyro projected on the gravity axis (vehicle yaw)"},
               "truth": "Jammertest 2024 test windows (scheduled transmitter on), from Jammertest_metadata.json",
               "seconds_by_truth": kinds, **info}
    n = C.write_jsonl(a.out, profile, msgs)
    print(f"{vid}: {n} s; truth seconds {kinds}; gyro/GPS-heading corr {info['gyro_vs_gps_heading_corr']:+.2f} "
          f"-> sign {info['gyro_sign_applied']:+.0f}; wrote {a.out}")


if __name__ == "__main__":
    main()
