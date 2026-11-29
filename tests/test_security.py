"""
Security regression tests (Round 4). Every test reproduces an exploit or abuse case and asserts that it
no longer works. Run:  python -m pytest -q tests/test_security.py

Detector / challenge tests run in-process on simulated telemetry. Dashboard tests start the real bridge
(uvicorn) in a subprocess and attack it over HTTP / WebSocket.
"""
import argparse
import asyncio
import copy
import json
import math
import os
import random
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "simulator"), os.path.join(ROOT, "transforms", "detector"),
                os.path.join(ROOT, "dashboard")]

import shadowcheck_sim as sim                      # noqa: E402
import detector as D                               # noqa: E402
from challenge import ChallengeManager             # noqa: E402
from sensors import SensorAuth                     # noqa: E402

SECRET = "unit-test-secret"
WORLD = os.path.join(ROOT, "data", "world")
T0 = 1_800_000_000.0


class NullGT:
    def log(self, **kw):
        pass


class Sink:
    def __init__(self):
        self.buf = []

    def send(self, m):
        self.buf.append(m)


def make(challenges=True, secret=SECRET, seed=3):
    fleet = sim.Fleet(argparse.Namespace(per_route=2, seed=seed, auto_rate=0, world=WORLD, sensor_key=secret),
                      NullGT())
    towers = D.load_towers(os.path.join(WORLD, "towers.csv"))
    cm = ChallengeManager(towers, rng=random.Random(seed), log=lambda s: None) if challenges else None
    det = D.Detector(towers, log=lambda s: None, challenges=cm, auth=SensorAuth(secret) if secret else None)
    return fleet, det


def drive(fleet, det, seconds, t=T0, keep=None):
    """Run the fleet; returns (t, events, last message per car)."""
    sink, evs, last = Sink(), [], {}
    for _ in range(seconds):
        t += 1.0
        fleet.tick(1.0, t, sink)
        for m in sink.buf:
            if m.get("type") == "telemetry":
                last[m["vehicle_id"]] = m
            for ev in det.process(m, t + 0.1):
                evs.append(ev)
                if ev.get("type") == "challenge" and keep is not None:
                    keep.append(ev)
        sink.buf.clear()
    return t, evs, last


def next_msg(fleet, vid, t):
    sink = Sink()
    fleet.tick(1.0, t, sink)
    return [m for m in sink.buf if m.get("vehicle_id") == vid and m.get("type") == "telemetry"][0], sink.buf


# ------------------------------------------------------------------ challenge-response

def issue(det, vid, t):
    st = det.vehicles[vid]
    return det.challenges._issue(st, t, "spot_check", 2)[0]


def test_wrong_vehicle_response_does_not_consume_challenge():
    fleet, det = make()
    t, _, _ = drive(fleet, det, 90)
    ch = issue(det, "V01", t)
    forged = fleet.vehicles["V02"].respond(ch, t)           # V02 answers V01's challenge
    assert det.process(forged, t + 0.5) == []
    assert ch["challenge_id"] in det.challenges.pending      # still waiting for V01
    real = fleet.vehicles["V01"].respond(ch, t)
    out = det.process(real, t + 0.6)
    assert out and out[0]["type"] == "challenge_result" and out[0]["vehicle_id"] == "V01"


def test_replayed_challenge_response_is_ignored():
    fleet, det = make()
    t, _, _ = drive(fleet, det, 90)
    ch = issue(det, "V01", t)
    resp = fleet.vehicles["V01"].respond(ch, t)
    assert det.process(resp, t + 0.5)                        # first answer is judged
    assert det.process(copy.deepcopy(resp), t + 0.7) == []   # replay: nothing


def test_expired_response_is_rejected():
    fleet, det = make()
    t, _, _ = drive(fleet, det, 90)
    ch = issue(det, "V01", t)
    resp = fleet.vehicles["V01"].respond(ch, t)
    det.challenges.timeout_s = 1.0
    det.challenges.tokens = 0.0                              # no retry budget
    det.challenges._timeouts(det, t + 5.0)
    assert det.process(resp, t + 5.1) == []


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), -float("inf"), 1e308, "-70", None, True, -1e9])
def test_malformed_rssi_never_crashes_or_passes(bad):
    fleet, det = make(secret=None)
    t, _, _ = drive(fleet, det, 90)
    ch = issue(det, "V01", t)
    resp = fleet.vehicles["V01"].respond(ch, t)
    resp["data"]["tower_neighbors"] = [{"tower_id": n["tower_id"], "rssi_dbm": bad}
                                       for n in resp["data"].get("tower_neighbors", [])] or \
                                      [{"tower_id": "x", "rssi_dbm": bad}]
    resp["data"].pop("wheel_speed_kmh", None)
    out = det.process(resp, t + 0.5)
    assert det.stats["errors"] == 0
    assert out and out[0]["result"] in ("inconclusive",)


def test_forged_challenge_response_is_detected_and_does_not_consume():
    fleet, det = make()
    t, _, _ = drive(fleet, det, 90)
    ch = issue(det, "V01", t)
    resp = fleet.vehicles["V01"].respond(ch, t)
    resp["data"]["tower_neighbors"] = [{"tower_id": "404-22-1001-10001", "rssi_dbm": -60.0}]   # altered
    out = det.process(resp, t + 0.5)
    assert out and out[0]["result"] == "forged"
    assert ch["challenge_id"] in det.challenges.pending
    unsigned = fleet.vehicles["V01"].respond(ch, t)
    unsigned.pop("sig")
    assert det.process(unsigned, t + 0.6)[0]["result"] == "forged"


def test_challenge_readings_are_checked_against_telemetry():
    fleet, det = make(secret=None)
    t, _, _ = drive(fleet, det, 120)
    st = det.vehicles["V01"]
    ch = issue(det, "V01", t)
    ch["request"] = ["wheel_speed", "odometer", "fuel", "tyres"]
    det.challenges.pending[ch["challenge_id"]]["request"] = ch["request"]
    resp = fleet.vehicles["V01"].respond(ch, t)
    resp["data"]["odometer_km"] = resp["data"]["odometer_km"] + 40.0       # telemetry says otherwise
    out = det.process(resp, t + 0.5)
    assert out[0]["result"] == "disagrees" and "contradict the telemetry" in out[0]["detail"]
    assert st.challenge_confirm_pending                                     # second strike requested


def test_challenge_budget_and_per_car_cap():
    fleet, det = make()
    t, _, _ = drive(fleet, det, 90)
    cm = det.challenges
    cm.tokens, cm.last_refill = 0.0, t + 100        # budget spent, nothing to refill
    st = det.vehicles["V01"]
    st.active["suspected_attack"] = {"alert_id": "x"}
    before = cm.stats["sent"]
    cm.tick(det, st, {}, t + 100, {})
    assert cm.stats["sent"] == before and cm.stats["denied_budget"] >= 1
    # per-car cap: 4 challenges in 10 minutes, then refused even with budget
    cm.tokens = 100.0
    c = cm._car("V01")
    c["open"], c["last"] = None, -1e18
    c["times"].extend([t + 90, t + 91, t + 92, t + 93])
    cm.tick(det, st, {}, t + 100, {})
    assert cm.stats["sent"] == before and cm.stats["denied_cap"] >= 1


def test_pending_challenges_expire():
    fleet, det = make()
    t, _, _ = drive(fleet, det, 90)
    for vid in ("V01", "V02", "V03"):
        issue(det, vid, t)
    det.challenges.tokens = 0.0
    det.challenges._timeouts(det, t + 60)
    assert not det.challenges.pending


# ------------------------------------------------------------------ telemetry input

def test_nan_and_infinite_sensor_values_are_rejected_without_affecting_others():
    fleet, det = make(challenges=False, secret=None)
    t, _, last = drive(fleet, det, 60)
    before = det.stats["invalid"]
    for i, (field, val) in enumerate((("wheel_speed_kmh", float("nan")), ("rpm", float("inf")),
                                      ("odometer_km", -float("inf")), ("fuel_l", 1e308))):
        m = copy.deepcopy(last["V01"])
        m["msg_id"] = f"bad-{field}"
        m["seq"] += 1 + i
        m["ts"] += 1000 * (1 + i)
        m["can"][field] = val
        det.process(m, t + 1 + i)
    assert det.stats["invalid"] - before == 4            # every one rejected by validation
    assert det.stats["errors"] == 0
    assert "V02" in det.vehicles and not det.vehicles["V02"].active


def test_oversized_and_html_vehicle_ids_get_no_state():
    fleet, det = make(challenges=False, secret=None)
    t, _, last = drive(fleet, det, 5)
    for vid in ("V" * 5000, "<img src=x onerror=alert(1)>", "", 42, None, "V01\nV02"):
        m = copy.deepcopy(last["V01"])
        m["vehicle_id"] = vid
        m["msg_id"] = f"id-{random.random()}"
        assert det.process(m, t + 1) == []
    assert set(det.vehicles) <= {f"V{i:02d}" for i in range(1, 30)}


def test_oversized_message_ids_are_bounded_and_still_deduplicated():
    fleet, det = make(challenges=False, secret=None)
    t, _, last = drive(fleet, det, 5)
    m = copy.deepcopy(last["V01"])
    m["msg_id"] = "x" * 100_000
    m["seq"] += 1
    det.process(m, t + 1)
    assert all(len(k) <= 128 for k in det.seen)
    out = det.process(copy.deepcopy(m), t + 1.2)
    assert any("duplicate_msg_id" in (e.get("signals_triggered") or []) for e in out if e.get("type") == "alert")


def test_arbitrary_vehicle_creation_is_capped(monkeypatch):
    monkeypatch.setattr(D, "MAX_VEHICLES", 50)
    fleet, det = make(challenges=False, secret=None)
    t, _, last = drive(fleet, det, 2)
    for i in range(500):
        m = copy.deepcopy(last["V01"])
        m["vehicle_id"] = f"FLOOD{i}"
        m["msg_id"] = f"flood-{i}"
        det.process(m, t + 1)
    assert len(det.vehicles) <= 50
    assert det.stats.get("vehicle_table_full", 0) > 0


def test_sensor_reading_changed_after_signing_is_caught():
    fleet, det = make(challenges=False)
    t, _, _ = drive(fleet, det, 60)
    m, _ = next_msg(fleet, "V01", t + 1)
    m["can"]["fuel_l"] = round(m["can"]["fuel_l"] + 5, 3)
    out = det.process(m, t + 1.1)
    st = next(e for e in out if e.get("type") == "vehicle_state")
    assert st["signed"] is False
    assert det.vehicles["V01"].sig_bad


def test_replayed_signed_telemetry_is_caught():
    fleet, det = make(challenges=False)
    t, _, last = drive(fleet, det, 60)
    old = copy.deepcopy(last["V01"])
    drive(fleet, det, 5, t)
    old["msg_id"] = "replayed-new-id"          # fresh id so de-duplication does not hide it
    det.process(old, t + 7)
    assert det.vehicles["V01"].sig_bad


def test_unsigned_telemetry_flagged_when_signing_is_on():
    fleet, det = make(challenges=False)
    t, _, _ = drive(fleet, det, 30)
    m, _ = next_msg(fleet, "V01", t + 1)
    m.pop("sig")
    out = det.process(m, t + 1.1)
    assert any(e.get("type") == "alert" and e["label"] == "data_quality"
               and "sensor_signature_missing" in e["signals_triggered"] for e in out)


def test_odometer_rollback_is_flagged_not_treated_as_reboot():
    fleet, det = make(challenges=False, secret=None)
    t, _, _ = drive(fleet, det, 90)
    fleet.start_sensor_attack(fleet.vehicles["V01"], "odo_rollback", t)
    t, evs, _ = drive(fleet, det, 15, t)
    assert not any(e.get("type") == "device_reset" and e["vehicle_id"] == "V01" for e in evs)
    assert any(e.get("type") == "alert" and e["vehicle_id"] == "V01" and "odometer_rollback" in e["signals_triggered"]
               for e in evs)


def test_forged_serving_cell_is_flagged():
    fleet, det = make(challenges=False, secret=None)
    t, _, _ = drive(fleet, det, 90)
    fleet.start_sensor_attack(fleet.vehicles["V01"], "cell_forge", t)
    t, evs, _ = drive(fleet, det, 20, t)
    assert any(e.get("type") == "alert" and e["vehicle_id"] == "V01" for e in evs)


# ------------------------------------------------------------------ dashboard bridge

def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def bridge():
    port = _free_port()
    env = {**os.environ, "DEMO_FEED": "1", "CONSOLE_PIN": "A" * 70, "TRUST_PROXY": "0",
           "CONSOLE_RATE_PER_MIN": "1000", "MAX_WS_CLIENTS": "3"}
    env.pop("VIEW_TOKEN", None)
    p = subprocess.Popen([sys.executable, "-m", "uvicorn", "bridge:app", "--port", str(port), "--log-level", "warning", "--no-proxy-headers"],
                         cwd=os.path.join(ROOT, "dashboard"), env=env)
    for _ in range(50):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1)
            break
        except Exception:
            time.sleep(0.2)
    yield f"127.0.0.1:{port}"
    p.terminate()
    p.wait(5)


def post(host, body, headers=None):
    req = urllib.request.Request(f"http://{host}/api/command", data=json.dumps(body).encode(),
                                 headers={"content-type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def test_pin_truncation_bypass_is_closed(bridge):
    code, _ = post(bridge, {"pin": "A" * 64 + "WRONG", "command": "attack V07 jump"})
    assert code == 401
    code, body = post(bridge, {"pin": "A" * 70, "command": "attack V07 jump"})
    assert code == 503 and body["accepted"] and not body["published"]      # demo: never claims "sent"


def test_unauthorized_and_injected_commands_are_rejected(bridge):
    for cmd in ("attack V07 jump; rm -rf /", "attack V99x jump", "shutdown", "clear V07 && x", "a" * 500,
                "trip R1 10 80 45 rm", "sattack V07 os.system", "trip R1 10 900 45 drift"):
        code, _ = post(bridge, {"pin": "A" * 70, "command": cmd})
        assert code == 400, cmd


def test_wrong_pin_lockout_cannot_be_bypassed_with_forwarded_for(bridge):
    for i in range(5):
        post(bridge, {"pin": f"bad{i}", "command": "clear all"}, {"x-forwarded-for": f"10.0.0.{i}"})
    code, _ = post(bridge, {"pin": "A" * 70, "command": "clear all"}, {"x-forwarded-for": "10.9.9.9"})
    assert code == 429                                  # locked out despite a "new" forwarded address


def _ws(host, origin=None, path="/ws"):
    import websockets

    async def go():
        hdrs = {"Origin": origin} if origin else {}
        try:
            async with websockets.connect(f"ws://{host}{path}", additional_headers=hdrs, open_timeout=3) as w:
                return json.loads(await asyncio.wait_for(w.recv(), 3))["type"]
        except Exception as e:                           # noqa: BLE001
            return f"refused:{type(e).__name__}"
    return asyncio.run(go())


def test_websocket_rejects_foreign_origin(bridge):
    assert _ws(bridge, origin="https://evil.example").startswith("refused")
    assert _ws(bridge, origin=f"http://{bridge}") == "snapshot"


def test_snapshot_status_distinguishes_demo(bridge):
    with urllib.request.urlopen(f"http://{bridge}/health", timeout=3) as r:
        assert json.loads(r.read())["status"] == "demo"


def test_viewer_token_enforced():
    port = _free_port()
    env = {**os.environ, "DEMO_FEED": "1", "VIEW_TOKEN": "s3cret-token"}
    p = subprocess.Popen([sys.executable, "-m", "uvicorn", "bridge:app", "--port", str(port), "--log-level", "warning", "--no-proxy-headers"],
                         cwd=os.path.join(ROOT, "dashboard"), env=env)
    try:
        host = f"127.0.0.1:{port}"
        for _ in range(50):
            try:
                urllib.request.urlopen(f"http://{host}/health", timeout=1)
                break
            except Exception:
                time.sleep(0.2)
        with pytest.raises(urllib.error.HTTPError):
            urllib.request.urlopen(f"http://{host}/", timeout=3)
        assert urllib.request.urlopen(f"http://{host}/?token=s3cret-token", timeout=3).status == 200
        assert _ws(host).startswith("refused")
        assert _ws(host, path="/ws?token=s3cret-token") == "snapshot"
    finally:
        p.terminate()
        p.wait(5)


def test_malicious_ids_and_types_from_the_topic_are_neutralised():
    import bridge as B
    assert B.normalize({"type": "vehicle_state", "vehicle_id": "<script>alert(1)</script>", "lat": 1, "lon": 2}) is None
    n = B.normalize({"type": "incident", "incident_id": "i1", "kind": "<img src=x onerror=alert(1)>" * 5,
                     "vehicles": ["V01"]})
    assert len(n["type"]) <= 32
    html = open(os.path.join(ROOT, "dashboard", "static", "index.html")).read()
    import re
    # every Leaflet tooltip gets a text-only element, never an HTML string
    assert not re.search(r"bindTooltip\((?!tip\()", html)


def test_dashboard_state_is_bounded():
    import bridge as B
    hub = B.Hub()
    for i in range(3000):
        n = B.normalize({"type": "vehicle_state", "vehicle_id": f"X{i}", "lat": 18.5, "lon": 73.8,
                         "ts": int(time.time() * 1000)})
        hub.apply(n)
    assert len(hub.vehicles) <= B.MAX_VEHICLES


def test_excessive_requests_are_rate_limited():
    port = _free_port()
    env = {**os.environ, "DEMO_FEED": "1", "CONSOLE_PIN": "123456", "CONSOLE_RATE_PER_MIN": "5", "TRUST_PROXY": "0"}
    p = subprocess.Popen([sys.executable, "-m", "uvicorn", "bridge:app", "--port", str(port), "--log-level", "warning", "--no-proxy-headers"],
                         cwd=os.path.join(ROOT, "dashboard"), env=env)
    try:
        host = f"127.0.0.1:{port}"
        for _ in range(50):
            try:
                urllib.request.urlopen(f"http://{host}/health", timeout=1)
                break
            except Exception:
                time.sleep(0.2)
        codes = [post(host, {"pin": "123456", "command": "clear all"})[0] for _ in range(8)]
        assert codes.count(429) >= 3
    finally:
        p.terminate()
        p.wait(5)
