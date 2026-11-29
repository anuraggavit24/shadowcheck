#!/usr/bin/env python3
"""
Replay real driving data (converted by tools/realdata/*.py) through the ShadowCheck detector.

Three modes, chosen automatically or with --mode:

  clean    Every alert is a false alarm (comma2k19, Oligeri traces, VAARA outside the test windows).
           Reports alert episodes per label, per vehicle-hour, and which signals fired.

  inject   Clean real tracks with attacks injected at random times (--attacks jump,drift,freeze,bigjump;
           --trials per attack). Each trial replays the whole file through a fresh detector; the attack
           starts after a warm-up and lasts --attack-s seconds. Reports detection rate, time to the first
           alert, how far the fake position had moved by then, and the label it got. Injection edits only
           the GNSS fields (position / speed / heading, and every per-receiver solution: a spoofer hits the
           antenna, so a second receiver in the same car is fooled too). Wheels, IMU, AGC and the network
           position are left as recorded - they are what a GNSS spoofer cannot change.

  windows  Data with real attack windows (VAARA / Jammertest 2024). For every test window: was there an
           alert inside it, how long after the window opened, with which signals. Alerts outside any window
           are counted as false alarms (with their signals, because Jammertest transmitters sometimes ran
           a little before or after the logged window).

The detector runs exactly as in production except: no towers/roads/terrain (none for these places),
no challenges, no signatures, no trip audits (the cars cannot answer). The fleet sensor profile
("absent" in the file header) is passed as Detector(absent=...), like ABSENT_SENSORS in Condense.

    python tools/replay_real.py data/real/comma.jsonl --mode inject --trials 20
    python tools/replay_real.py data/real/vaara_*.jsonl --mode windows
    python tools/replay_real.py data/real/oligeri_*.jsonl --mode clean --report reports/real_oligeri.json
"""
import argparse
import collections
import glob
import json
import math
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "transforms", "detector"), os.path.join(ROOT, "tools", "realdata")]
import common as C                 # noqa: E402
from detector import Detector      # noqa: E402

WARMUP_S = 180          # attacks start after this much clean driving in the file
LATENCY_S = 0.4         # simulated broker latency (+ jitter)


def run(msgs, absent, inject=None, seed=0):
    """Replay messages through a fresh detector. inject(msg) -> modified msg (or None = unchanged).
    Returns (episodes, detector). An episode = {label, vid, t0, t_last, signals, peak}."""
    det = Detector({}, log=lambda s: None, absent=absent)
    rng = random.Random(seed)
    eps = {}
    for m in msgs:
        mm = inject(m) if inject else m
        now = mm["ts"] / 1000.0 + LATENCY_S + rng.uniform(0, 0.3)
        for ev in det.process(mm, now):
            if ev.get("type") != "alert" or ev.get("state") != "active":
                continue
            e = eps.get(ev["alert_id"])
            t = ev["telemetry_ts"] / 1000.0 if ev.get("telemetry_ts") else now
            if e is None:
                e = eps[ev["alert_id"]] = {"label": ev["label"], "vid": ev["vehicle_id"], "t0": t, "t_last": t,
                                           "signals": collections.Counter(), "peak": 0.0, "reason": ev["reason"]}
            e["t_last"] = t
            e["peak"] = max(e["peak"], ev["confidence"])
            for s in ev["signals_triggered"]:
                e["signals"][s] += 1
    return list(eps.values()), det


# ------------------------------------------------------------------ attacks
def make_attack(kind, t0_ms, dur_s, bearing, rate):
    t1_ms = t0_ms + dur_s * 1000
    frozen = {}

    def offset(g, d_m, brg):
        lat, lon = g["lat"], g["lon"]
        b = math.radians(brg)
        g["lat"] = round(lat + math.degrees(d_m * math.cos(b) / C.EARTH_R), 7)
        g["lon"] = round(lon + math.degrees(d_m * math.sin(b) / (C.EARTH_R * math.cos(math.radians(lat)))), 7)

    def inject(m):
        if not (t0_ms <= m["ts"] < t1_ms) or not m["gps"].get("fix"):
            return None if False else m
        m = json.loads(json.dumps(m))                 # deep copy: never edit the recording
        g = m["gps"]
        el = (m["ts"] - t0_ms) / 1000.0
        sols = g.get("solutions") or {}
        targets = [g] + [v for v in sols.values() if isinstance(v, dict) and "lat" in v]
        if kind == "jump":
            for t in targets:
                offset(t, 1000.0, bearing)
        elif kind == "bigjump":
            for t in targets:
                offset(t, 50_000.0, bearing)
        elif kind == "drift":
            for t in targets:
                offset(t, rate * el, bearing)
        elif kind == "freeze":
            if not frozen:
                frozen.update(lat=g["lat"], lon=g["lon"], hdg=g.get("heading_deg", 0.0),
                              sols={k: (v.get("lat"), v.get("lon")) for k, v in sols.items() if isinstance(v, dict)})
            g["lat"], g["lon"], g["speed_kmh"], g["heading_deg"] = frozen["lat"], frozen["lon"], 0.0, frozen["hdg"]
            for k, v in sols.items():
                if isinstance(v, dict) and k in frozen["sols"]:
                    v["lat"], v["lon"] = frozen["sols"][k]
        m["_truth"] = {"kind": "injected", "attack": kind, "t0": t0_ms}
        return m

    return inject


def split_vehicles(msgs):
    by = collections.defaultdict(list)
    for m in msgs:
        by[m["vehicle_id"]].append(m)
    return {k: sorted(v, key=lambda x: x["ts"]) for k, v in by.items()}


def fmt_signals(counter, n=4):
    return ", ".join(f"{k}" for k, _ in counter.most_common(n))


# ------------------------------------------------------------------ modes
def mode_clean(files):
    rows, all_eps, hours = [], [], 0.0
    for f in files:
        prof, msgs = C.read_jsonl(f)
        absent = prof.get("absent", [])
        for vid, vm in split_vehicles(msgs).items():
            eps, det = run(vm, absent)
            h = (vm[-1]["ts"] - vm[0]["ts"]) / 3.6e6
            hours += h
            all_eps += eps
            rows.append({"file": os.path.basename(f), "vehicle": vid, "hours": round(h, 3),
                         "episodes": [{"label": e["label"], "start_s": round(e["t0"] - vm[0]["ts"] / 1000.0),
                                       "dur_s": round(e["t_last"] - e["t0"]), "signals": dict(e["signals"])}
                                      for e in eps], "detector_errors": det.stats["errors"],
                         "invalid": det.stats["invalid"]})
    by_label = collections.Counter(e["label"] for e in all_eps)
    sigs = collections.Counter()
    for e in all_eps:
        sigs.update(set(e["signals"]))
    print(f"\nCLEAN replay: {len(rows)} vehicle(s), {hours:.2f} vehicle-hours of real driving")
    print(f"  false alarm episodes: {dict(by_label) or 'none'}"
          + (f"  ({sum(by_label.values()) / hours:.2f} per vehicle-hour)" if hours > 0 else ""))
    if sigs:
        print(f"  signals behind them: {dict(sigs.most_common())}")
    for r in rows:
        print(f"  {r['vehicle']:<22} {r['hours']:6.2f} h  episodes={len(r['episodes'])}  invalid msgs={r['invalid']}"
              f"  errors={r['detector_errors']}")
    return {"mode": "clean", "vehicle_hours": round(hours, 3), "false_alarm_episodes": dict(by_label),
            "per_vehicle_hour": round(sum(by_label.values()) / hours, 3) if hours else None,
            "signals": dict(sigs), "vehicles": rows}


def mode_inject(files, attacks, trials, attack_s, rate, seed):
    rng = random.Random(seed)
    results = collections.defaultdict(list)
    base_fa = collections.Counter()
    for f in files:
        prof, msgs = C.read_jsonl(f)
        absent = prof.get("absent", [])
        vehicles = split_vehicles(msgs)
        usable = {k: v for k, v in vehicles.items()
                  if (v[-1]["ts"] - v[0]["ts"]) / 1000.0 > WARMUP_S + 60}
        if not usable:
            print(f"  {os.path.basename(f)}: no track longer than {WARMUP_S + 60} s - skipped "
                  f"(attacks need a warm-up of real clean driving first)")
            continue
        for kind in attacks:
            for k in range(trials):
                vid = rng.choice(sorted(usable))
                vm = usable[vid]
                t_start, t_end = vm[0]["ts"] + WARMUP_S * 1000, vm[-1]["ts"] - 60_000
                dur = min(attack_s, (t_end - t_start) / 1000.0)
                t0 = rng.uniform(t_start, max(t_start, t_end - dur * 1000))
                inj = make_attack(kind, t0, dur, rng.uniform(0, 360), rate)
                eps, _ = run(vm, absent, inject=inj, seed=k)
                before = [e for e in eps if e["t0"] < t0 / 1000.0 - 1]
                after = [e for e in eps if e["t0"] >= t0 / 1000.0 - 1 and e["t0"] <= t0 / 1000.0 + dur + 20]
                for e in before:
                    base_fa[e["label"]] += 1
                first = min(after, key=lambda e: e["t0"]) if after else None
                lat = round(first["t0"] - t0 / 1000.0, 1) if first else None
                labels = sorted({e["label"] for e in after})
                offset = None
                if lat is not None:
                    offset = {"jump": 1000.0, "bigjump": 50000.0, "drift": rate * max(lat, 0), "freeze": None}[kind]
                results[kind].append({"file": os.path.basename(f), "vehicle": vid, "t0": int(t0), "dur_s": round(dur),
                                      "detected": first is not None, "latency_s": lat, "labels": labels,
                                      "offset_m_at_detection": None if offset is None else round(offset),
                                      "signals": dict(first["signals"]) if first else {}})
    print(f"\nINJECTED attacks on real tracks ({trials} trials each, attack up to {attack_s} s, drift {rate} m/s)")
    summary = {}
    for kind, rs in results.items():
        det = [r for r in rs if r["detected"]]
        lats = sorted(r["latency_s"] for r in det)
        att = sum(1 for r in det if "suspected_attack" in r["labels"])
        sigs = collections.Counter()
        for r in det:
            sigs.update(r["signals"].keys())
        med = lats[len(lats) // 2] if lats else None
        summary[kind] = {"trials": len(rs), "detected": len(det), "attack_label": att, "median_latency_s": med,
                         "signals": dict(sigs.most_common())}
        print(f"  {kind:<8} detected {len(det)}/{len(rs)}  (attack label {att}, the rest sensor_fault)  "
              f"median time-to-alert {med if med is not None else '-'} s   signals: {fmt_signals(sigs)}")
    print(f"  false alarms BEFORE the attack started (clean part of the same runs): {dict(base_fa) or 'none'}")
    return {"mode": "inject", "attack_s": attack_s, "drift_rate_ms": rate, "summary": summary,
            "false_alarms_before_attack": dict(base_fa), "trials": results}


def mode_windows(files):
    out = []
    totals = collections.Counter()
    fa_sig = collections.Counter()
    clean_hours = 0.0
    for f in files:
        prof, msgs = C.read_jsonl(f)
        absent = prof.get("absent", [])
        for vid, vm in split_vehicles(msgs).items():
            eps, det = run(vm, absent)
            # windows present in this recording
            wins = collections.OrderedDict()
            clean_s = 0
            for m in vm:
                tr = m.get("_truth") or {}
                if tr.get("kind") in ("jamming", "spoofing", "meaconing"):
                    t = m["ts"] / 1000.0
                    # one entry per contiguous run (a test id that ran twice is two windows)
                    key = next((k for k, w in reversed(wins.items())
                                if k[0] == tr["test"] and t - w["end"] <= 120), None)
                    if key is None:
                        key = (tr["test"], tr["kind"], len(wins))
                    w = wins.setdefault(key, {"start": t, "end": t, "fix_s": 0, "s": 0})
                    w["end"] = m["ts"] / 1000.0
                    w["s"] += 1
                    w["fix_s"] += 1 if m["gps"].get("fix") else 0
                elif tr.get("kind") == "clean":
                    clean_s += 1
            clean_hours += clean_s / 3600.0
            # merge windows with the same test id that are split by a gap (sub-windows in the metadata)
            res = []
            for (tid, kind, _n), w in wins.items():
                inside = [e for e in eps if w["start"] - 5 <= e["t0"] <= w["end"] + 30
                          or (e["t0"] < w["start"] and e["t_last"] >= w["start"])]
                first = min(inside, key=lambda e: e["t0"]) if inside else None
                sigs = collections.Counter()
                for e in inside:
                    sigs.update(set(e["signals"]))
                res.append({"test": tid, "kind": kind, "seconds": w["s"], "detected": bool(inside),
                            "labels": sorted({e["label"] for e in inside}),
                            "time_to_alert_s": None if not first else round(max(0.0, first["t0"] - w["start"]), 1),
                            "signals": dict(sigs)})
                totals[(kind, "windows")] += 1
                totals[(kind, "detected")] += 1 if inside else 0
                totals[(kind, "attack_label")] += 1 if any(e["label"] == "suspected_attack" for e in inside) else 0
            # alerts outside every window = false alarms (by the schedule)
            spans = [(w["start"] - 5, w["end"] + 30) for w in wins.values()]
            outside = [e for e in eps if not any(a <= e["t0"] <= b or (e["t0"] < a and e["t_last"] >= a)
                                                  for a, b in spans)]
            fa = []
            for e in outside:
                fa_sig.update(set(e["signals"]))
                fa.append({"label": e["label"], "at_utc_s": round(e["t0"]), "dur_s": round(e["t_last"] - e["t0"]),
                           "signals": dict(e["signals"])})
            totals["false_alarm_episodes"] += len(outside)
            out.append({"file": os.path.basename(f), "vehicle": vid, "windows": res, "false_alarms": fa,
                        "clean_hours": round(clean_s / 3600.0, 2), "invalid": det.stats["invalid"],
                        "errors": det.stats["errors"]})
            print(f"\n{vid} ({os.path.basename(f)}): {len(res)} attack windows, {clean_s / 3600.0:.2f} h outside windows")
            for r in res:
                print(f"  {r['kind']:<9} {r['test']:<7} {r['seconds']:5d} s  "
                      f"{'DETECTED' if r['detected'] else 'missed  '} "
                      f"{'' if r['time_to_alert_s'] is None else str(r['time_to_alert_s']) + ' s':>8}  "
                      f"{','.join(r['labels']):<30} {', '.join(sorted(r['signals']))}")
            if fa:
                print(f"  outside windows: {len(fa)} alert episode(s): "
                      + "; ".join(f"{x['label']}[{', '.join(sorted(x['signals']))}]" for x in fa[:6]))
    print("\nTOTAL by attack kind:")
    for kind in ("jamming", "spoofing", "meaconing"):
        n = totals[(kind, "windows")]
        if n:
            print(f"  {kind:<9} windows {n}: detected {totals[(kind, 'detected')]}, "
                  f"as suspected_attack {totals[(kind, 'attack_label')]}")
    print(f"  alert episodes outside the logged windows: {totals['false_alarm_episodes']} in {clean_hours:.2f} h "
          f"(signals: {dict(fa_sig.most_common())})")
    return {"mode": "windows", "recordings": out,
            "totals": {f"{k[0]}_{k[1]}" if isinstance(k, tuple) else k: v for k, v in totals.items()},
            "clean_hours": round(clean_hours, 2), "outside_window_signals": dict(fa_sig)}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+", help="adapter output .jsonl files (globs ok)")
    ap.add_argument("--mode", choices=["auto", "clean", "inject", "windows"], default="auto")
    ap.add_argument("--attacks", default="jump,drift,freeze,bigjump")
    ap.add_argument("--trials", type=int, default=10)
    ap.add_argument("--attack-s", type=float, default=300.0)
    ap.add_argument("--drift-rate", type=float, default=1.0, help="m/s for the drift attack")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--report", help="write the full result as JSON here")
    a = ap.parse_args()
    files = sorted({p for f in a.files for p in (glob.glob(f) or [f])})
    mode = a.mode
    if mode == "auto":
        prof, msgs = C.read_jsonl(files[0])
        kinds = {(m.get("_truth") or {}).get("kind") for m in msgs[:: max(1, len(msgs) // 2000)]}
        mode = "windows" if kinds & {"jamming", "spoofing", "meaconing"} else "clean"
    if mode == "clean":
        rep = mode_clean(files)
    elif mode == "inject":
        rep = mode_inject(files, [x.strip() for x in a.attacks.split(",") if x.strip()], a.trials,
                          a.attack_s, a.drift_rate, a.seed)
    else:
        rep = mode_windows(files)
    rep["files"] = [os.path.basename(f) for f in files]
    if a.report:
        os.makedirs(os.path.dirname(os.path.abspath(a.report)), exist_ok=True)
        with open(a.report, "w") as f:
            json.dump(rep, f, indent=1, default=str)
        print(f"\nreport -> {a.report}")


if __name__ == "__main__":
    main()
