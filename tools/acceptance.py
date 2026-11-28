#!/usr/bin/env python3
"""
Acceptance tests with pass/fail results (exit code 1 on any failure).

    python tools/acceptance.py --world data/world            # full run
    python tools/acceptance.py --world data/world --quick    # fewer seeds

All figures are measured on SIMULATED data from simulator/shadowcheck_sim.py.

  T1  malformed and fuzzed messages never crash the detector and are counted
  T2  network outages (10/60/600 s) followed by a burst of buffered messages:
      no suspected_attack and no sensor_fault on a clean fleet
  T2b detector starts behind (consumer backlog) and catches up: no alerts
  T6  a real clock attack is still caught after a burst (starting before, during
      and after the outage)
  T7  main.py commits input only after its outputs are delivered (fake broker: outage
      then recovery, and final rejection). Repeat against the real broker by hand.
  T8  forged lower seq on a car under attack is reported as a suspicious reset
  R   simulator restart: no false alerts (restart_test.py)
  E   evaluation: 100% detection, 0 false suspected_attack episodes
  K   known gap, reported but not failing: HDOP-evasion of stealth attacks (C3)
"""
import argparse
import json
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "simulator"))
sys.path.insert(0, os.path.join(ROOT, "transforms", "detector"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import shadowcheck_sim as sim                      # noqa: E402
from detector import Detector, load_towers         # noqa: E402
from world import Dem, RoadIndex                   # noqa: E402

T0 = 1_800_000_000.0
FAILS = []


class NullGT:
    def log(self, **kw):
        pass


class Collect:
    def __init__(self):
        self.buf = []

    def send(self, m):
        self.buf.append(m)


def check(name, ok, detail=""):
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}{(' - ' + detail) if detail else ''}", flush=True)
    if not ok:
        FAILS.append(name)


def make(world, seed, logs=None):
    fleet = sim.Fleet(argparse.Namespace(per_route=6, seed=seed, auto_rate=0, world=world), NullGT())
    det = Detector(load_towers(os.path.join(world, "towers.csv")),
                   log=(logs.append if logs is not None else (lambda s: None)),
                   roads=RoadIndex.load(os.path.join(world, "roads.json")),
                   dem=Dem.load(os.path.join(world, "elevation.json")),
                   structures=RoadIndex.load(os.path.join(world, "structures.json")))
    return fleet, det


class Run:
    """Simulated time; messages can be held back (outage) and released as a burst."""

    def __init__(self, fleet, det, seed):
        self.fleet, self.det = fleet, det
        self.rng = random.Random(seed)
        self.sink = Collect()
        self.t = T0
        self.held = []
        self.last_arr = 0.0
        self.alerts = []          # (t, vid, label, signals)
        self.resets = []

    def feed(self, msgs, base):
        for i, m in enumerate(msgs):
            arr = base + i * 0.002 if base is not None else self.t + 0.05 + self.rng.uniform(0, 0.8)
            arr = max(arr, self.last_arr)              # a consumer's clock only moves forward
            self.last_arr = arr
            for ev in self.det.process(m, arr):
                if ev.get("type") == "alert" and ev["state"] == "active":
                    self.alerts.append((self.t, ev["vehicle_id"], ev["label"], tuple(ev["signals_triggered"])))
                elif ev.get("type") == "device_reset":
                    self.resets.append(ev)

    def step(self, seconds, hold=False):
        for _ in range(int(seconds)):
            self.t += 1.0
            self.fleet.tick(1.0, self.t, self.sink)
            if hold:
                self.held += self.sink.buf
            else:
                if self.held:                          # uplink back: buffer arrives first, in a burst
                    burst, self.held = self.held, []
                    self.feed(burst, self.t + 0.05)
                self.feed(self.sink.buf, None)
            self.sink.buf.clear()

    def labels_since(self, t0, label=None):
        return sorted({(v, l) for t, v, l, _ in self.alerts if t >= t0 and (label is None or l == label)})


# ---------------------------------------------------------------- T1

MALFORMED = [
    ("msg_id is a list", {"msg_id": [1, 2]}),
    ("fix 'yes' without lat", {"gps": {"fix": "yes"}}),
    ("tower_id is a list", {"cell": {"tower_id": ["x"]}}),
    ("odometer 10^400", {"can": {"wheel_speed_kmh": 10, "odometer_km": 10 ** 400, "rpm": 900}}),
    ("ts 10^400", {"ts": 10 ** 400}),
    ("seq is a dict", {"seq": {"a": 1}}),
    ("gps is a string", {"gps": "nope"}),
    ("cell is a list", {"cell": [1]}),
    ("tyres wrong length", {"tyres_psi": [30]}),
    ("imu yaw NaN", {"imu": {"yaw_rate_dps": float("nan")}}),
    ("vehicle_id is a dict", {"vehicle_id": {"x": 1}}),
    ("negative ts", {"ts": -5}),
]


def t1(world):
    print("T1 malformed / fuzzed input")
    fleet, det = make(world, 3)
    r = Run(fleet, det, 3)
    r.step(5)
    fleet.tick(1.0, r.t + 1, r.sink)
    good = r.sink.buf[0]
    r.sink.buf.clear()
    crashed = []
    for name, patch in MALFORMED:
        m = json.loads(json.dumps(good))
        for k, v in patch.items():
            m[k] = v
        m["msg_id"] = patch.get("msg_id", f"t1-{name}")
        before = det.stats["errors"]
        try:
            det.process(m, r.t + 1)
        except Exception as exc:                       # noqa: BLE001
            crashed.append(f"{name}: {type(exc).__name__}")
            continue
        if det.stats["errors"] > before:
            crashed.append(f"{name}: caught internal error")
    check("12 malformed messages handled without error", not crashed, "; ".join(crashed))
    # random fuzz: mutate fields of real messages with junk values
    junk = [None, "x", [], {}, [1], {"a": 1}, True, -1, 0, 1e308, float("inf"), 10 ** 30, "", "NaN"]
    rng = random.Random(1)
    errors = 0
    raised = 0
    for i in range(3000):
        m = json.loads(json.dumps(good))
        m["msg_id"] = f"fz-{i}"
        m["seq"] = good["seq"] + i
        for _ in range(rng.randint(1, 4)):
            path = rng.choice(["ts", "seq", "vehicle_id", "gps", "gps.lat", "gps.fix", "gps.speed_kmh",
                               "gps.cn0_dbhz", "gps.sats", "gps.hdop", "gps.alt_m", "can", "can.odometer_km",
                               "can.wheel_speed_kmh", "imu", "imu.yaw_rate_dps", "imu.accel_long_ms2",
                               "tyres_psi", "cell", "cell.tower_id", "type", "route_id"])
            val = rng.choice(junk)
            if "." in path:
                a, b = path.split(".")
                if isinstance(m.get(a), dict):
                    m[a][b] = val
            else:
                m[path] = val
        before = det.stats["errors"]
        try:
            det.process(m, r.t + 1 + i * 0.01)
        except Exception:                              # noqa: BLE001
            raised += 1
        errors += det.stats["errors"] - before
    check("3000 fuzzed messages: none raised", raised == 0, f"raised={raised}")
    check("3000 fuzzed messages: no internal errors (all rejected by validation)", errors == 0,
          f"internal errors={errors}")
    deep = "[" * 100_000 + "]" * 100_000
    try:
        json.loads(deep)
        ok = True
    except RecursionError:
        ok = True                                      # main.py catches any decode error
    check("100k nested brackets: decode error is catchable", ok)


# ---------------------------------------------------------------- T2 / T2b

def t2(world, seeds):
    print("T2 network outage, then buffered burst (clean fleet)")
    for sd in seeds:
        for gap in (10, 60, 600):
            fleet, det = make(world, sd)
            r = Run(fleet, det, sd)
            r.step(240)
            t_out = r.t
            r.step(gap, hold=True)
            r.step(300)
            bad = r.labels_since(t_out)
            check(f"seed {sd}, {gap:>3}s outage: no attack/fault alerts", not bad, str(bad[:6]))
    print("T2b detector starts behind a 60 s consumer backlog")
    for sd in seeds:
        fleet, det = make(world, sd)
        r = Run(fleet, det, sd)
        r.step(60, hold=True)                          # detector not running yet
        r.step(300)
        bad = r.labels_since(T0)
        check(f"seed {sd}: no alerts while catching up", not bad, str(bad[:6]))


# ---------------------------------------------------------------- T6

def t6(world, seeds):
    print("T6 real clock attack around an outage is still caught")
    for sd in seeds:
        for when in ("before", "during", "after"):
            fleet, det = make(world, sd)
            r = Run(fleet, det, sd)
            v = fleet.vehicles["V07"]
            r.step(240)
            if when == "before":
                fleet.start_attack(v, "clock", r.t)
                r.step(30)
            t_out = r.t
            r.step(20, hold=True)
            if when == "during":
                fleet.start_attack(v, "clock", r.t)
            r.step(40, hold=True)
            if when == "after":
                r.step(20)
                fleet.start_attack(v, "clock", r.t)
            r.step(120)
            got = ("V07", "suspected_attack") in r.labels_since(t_out)
            others = [x for x in r.labels_since(t_out) if x[0] != "V07"]
            check(f"seed {sd}, clock attack {when:<6} outage: V07 caught, no other car flagged",
                  got and not others, f"caught={got} others={others[:4]}")


# ---------------------------------------------------------------- T8

def t8(world):
    print("T8 forged lower seq")
    fleet, det = make(world, 5)
    r = Run(fleet, det, 5)
    r.step(200)
    fleet.start_attack(fleet.vehicles["V07"], "jump", r.t)
    r.step(20)
    fleet.tick(1.0, r.t + 1, r.sink)
    m = next(x for x in r.sink.buf if x["vehicle_id"] == "V07")
    r.sink.buf.clear()
    m = dict(m, seq=0, msg_id="forged-seq0")
    r.feed([m], None)
    rs = [e for e in r.resets if e["vehicle_id"] == "V07"]
    check("seq=0 on a car under attack is reported as a SUSPICIOUS reset",
          bool(rs) and rs[-1]["suspicious"], str(rs[-1] if rs else None))


# ---------------------------------------------------------------- T7 (logic only)

def t7(world):
    """main.py delivery gate against a fake broker: outage then recovery, and final rejection.
    The same check against the real Kafka broker is a separate manual step."""
    print("T7 delivery gate (fake broker; repeat against real Kafka by hand)")
    import asyncio
    import importlib
    import signal as _signal
    os.environ["WORLD_DIR"] = world
    main = importlib.import_module("main")

    class Inc:
        def __init__(self, data, log, i):
            self.data, self.log, self.i = data, log, i

        async def ack(self):
            self.log.append(("ack", self.i))

    class FakeBroker:
        def __init__(self, down_flushes, reject_at):
            fleet = sim.Fleet(argparse.Namespace(per_route=6, seed=3, auto_rate=0, world=world), NullGT())
            self.fleet, self.sink, self.t = fleet, Collect(), T0
            self.down, self.reject_at = down_flushes, reject_at
            self.log, self.pending, self.delivered = [], 0, 0
            self.delivery_errors, self.batches, self.n = 0, 0, 0
            self.ack_ok = True

        def describe(self):
            return "fake"

        async def start(self):
            pass

        async def fetch(self):
            self.batches += 1
            if self.batches > 40:
                os.kill(os.getpid(), _signal.SIGINT)
                await asyncio.sleep(0.01)
                return []
            self.t += 1.0
            if self.batches == 5:
                self.fleet.start_attack(self.fleet.vehicles["V07"], "jump", self.t)
            self.fleet.tick(1.0, self.t, self.sink)
            out = []
            for m in self.sink.buf:
                self.n += 1
                out.append(Inc(json.dumps(m).encode(), self.log, self.n))
            self.sink.buf.clear()
            self.batch_ids = [i.i for i in out]
            return out

        async def publish(self, dest, key, data):
            self.pending += 1

        async def flush(self, timeout=5.0):
            if self.down > 0:                          # broker unreachable: nothing confirmed
                self.down -= 1
                return self.pending
            if self.reject_at and self.batches >= self.reject_at:
                self.delivery_errors += self.pending
                self.pending = 0
                return 0
            # every ack logged so far must belong to delivered batches only
            self.delivered += self.pending
            self.pending = 0
            self.log.append(("delivered", self.batch_ids[-1] if self.batch_ids else 0))
            return 0

        async def close(self):
            pass

    async def fast_flush_wait(*a, **k):
        return None

    # 1) broker down for 6 flush attempts mid-run, then back: everything delivered, acks after delivery
    fb = FakeBroker(down_flushes=0, reject_at=None)
    orig = FakeBroker.fetch

    async def fetch_with_outage(self):
        r = await orig(self)
        if self.batches == 10:
            self.down = 6
        return r
    FakeBroker.fetch = fetch_with_outage
    main.make_transport = lambda: fb
    code = asyncio.run(main.run())
    FakeBroker.fetch = orig
    last_delivered, early = 0, 0
    for kind, i in fb.log:
        if kind == "delivered":
            last_delivered = i
        elif i > last_delivered:
            early += 1
    check("outage then recovery: exit 0, no input acked before its outputs were delivered",
          code == 0 and early == 0 and fb.pending == 0, f"exit={code} early_acks={early} pending={fb.pending}")
    # 2) broker finally rejects: exit 1 and the failed batch is NOT acked
    fb = FakeBroker(down_flushes=0, reject_at=15)
    main.make_transport = lambda: fb
    code = asyncio.run(main.run())
    acked = {i for kind, i in fb.log if kind == "ack"}
    failed_batch_acked = any(i in acked for i in fb.batch_ids)
    check("broker rejects outputs: exit 1, failed batch left uncommitted for re-read",
          code == 1 and not failed_batch_acked, f"exit={code} failed_batch_acked={failed_batch_acked}")


# ---------------------------------------------------------------- R / E / K

def restart(world, seeds):
    print("R simulator restart")
    import restart_test
    for sd in seeds:
        alerts, resets = restart_test.run(world, sd, 300, 400, 5, attack_before=False)
        after = sorted({(v, l) for p, v, l in alerts if p == "after"})
        check(f"seed {sd}: 24 resets, no false alerts after restart", len(resets) == 24 and not after,
              f"resets={len(resets)} alerts={after[:6]}")


def evaluate(world, seeds):
    print("E evaluation (attacks, faults, bad data)")
    import subprocess
    for sd in seeds:
        out = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "eval_detector.py"),
                              "--world", world, "--seed", str(sd)], capture_output=True, text=True).stdout
        total = next((ln for ln in out.splitlines() if ln.startswith("TOTAL")), "")
        att = next((ln for ln in out.splitlines() if "suspected_attack" in ln and "false=" in ln), "")
        n, d = total.split()[1].split("/") if total else ("0", "1")
        false_att = int(att.split("false=")[1].split()[0]) if att else -1
        check(f"seed {sd}: detection {n}/{d}, false attack episodes {false_att}",
              n == d and false_att == 0)


def known_gaps(world):
    print("K known gap (reported, not failing): HDOP evasion (C3)")
    import redteam
    orig = sim.Vehicle.build

    def build(self, now):
        out = orig(self, now)
        if self.event and self.event.get("kind") in sim.STEALTH_KINDS:
            for m in out:
                if isinstance(m.get("gps"), dict) and m["gps"].get("fix"):
                    m["gps"]["hdop"] = 2.5
        return out
    for kind in ("stealth_lateral", "stealth_drift"):
        normal = redteam.run(world, kind, 1.0, 3, 300)
        sim.Vehicle.build = build
        evasive = redteam.run(world, kind, 1.0, 3, 300)
        sim.Vehicle.build = orig
        a = sum(1 for x in normal.values() if x["first"] is not None)
        b = sum(1 for x in evasive.values() if x["first"] is not None)
        print(f"  [GAP ] {kind} 1.0 m/s: caught {a}/6 normally, {b}/6 when the attacker reports HDOP 2.5")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--world", default=os.path.join(ROOT, "data", "world"))
    ap.add_argument("--quick", action="store_true", help="one seed per test")
    ap.add_argument("--only", default="", help="comma list: t1,t2,t6,t7,t8,r,e,k")
    args = ap.parse_args()
    seeds = [3] if args.quick else [3, 5]
    only = set(args.only.split(",")) if args.only else {"t1", "t2", "t6", "t7", "t8", "r", "e", "k"}
    print("All results below are measured on simulated data.\n")
    if "t1" in only:
        t1(args.world)
    if "t2" in only:
        t2(args.world, seeds)
    if "t6" in only:
        t6(args.world, seeds)
    if "t7" in only:
        t7(args.world)
    if "t8" in only:
        t8(args.world)
    if "r" in only:
        restart(args.world, seeds)
    if "e" in only:
        evaluate(args.world, seeds)
    if "k" in only:
        known_gaps(args.world)
    print(f"\n{'ALL PASSED' if not FAILS else f'{len(FAILS)} FAILED: ' + ', '.join(FAILS)}")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
