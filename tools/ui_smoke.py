#!/usr/bin/env python3
"""
End-to-end dashboard check without Kafka: simulator -> detector -> correlator -> bridge (real FastAPI app,
real WebSocket) -> headless Chrome. Drives a planned trip with a spoof (V25), a broken sensor (ticket),
a source-forged sensor and a regional attack, then loads the page, clicks the trip car, and checks that
the panels render, the trip audit table appears, the true track is drawn, and the browser logged no
JavaScript errors. Saves a screenshot.

    python tools/ui_smoke.py --out reports/ui_smoke.png      (needs: pip install playwright; a Chrome)
"""
import argparse
import asyncio
import json
import os
import random
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "simulator"),
                os.path.join(ROOT, "transforms", "detector"), os.path.join(ROOT, "transforms", "correlator"),
                os.path.join(ROOT, "dashboard")]
os.environ.setdefault("CONSOLE_PIN", "ui-smoke-pin")
os.environ["DEMO_FEED"] = "0"
os.environ["KAFKA_BOOTSTRAP"] = ""
import uvicorn                                   # noqa: E402

import bridge as B                               # noqa: E402
import shadowcheck_sim as sim                    # noqa: E402
from audit import TripAuditor                    # noqa: E402
from challenge import ChallengeManager           # noqa: E402
from correlator import Correlator                # noqa: E402
from detector import Detector, load_towers       # noqa: E402
from sensors import SensorAuth                   # noqa: E402
from world import Dem, RoadIndex                 # noqa: E402

W = os.path.join(ROOT, "data", "world")
SECRET = "ui-smoke-secret"


class NullGT:
    def log(self, **kw):
        pass


class Sink:
    def __init__(self):
        self.buf = []

    def send(self, m):
        self.buf.append(m)


def pipeline_events(seconds):
    fleet = sim.Fleet(argparse.Namespace(per_route=6, seed=3, auto_rate=0, world=W, sensor_key=SECRET), NullGT())
    towers = load_towers(os.path.join(W, "towers.csv"))
    aud = TripAuditor(towers, random_every_s=240, rng=random.Random(3), log=lambda s: None)
    aud.load(json.load(open(os.path.join(W, "handover_map.json"))))
    det = Detector(towers, log=lambda s: None, roads=RoadIndex.load(os.path.join(W, "roads.json")),
                   dem=Dem.load(os.path.join(W, "elevation.json")),
                   challenges=ChallengeManager(towers, rng=random.Random(3), log=lambda s: None),
                   auth=SensorAuth(SECRET), auditor=aud)
    cor = Correlator(towers, log=lambda s: None, llm_key="")
    sink, t = Sink(), time.time() - seconds - 5
    out = []
    for i in range(seconds):
        t += 1.0
        if i == 60:
            print(fleet.start_trip("R1", 5, 70, 30, "stealth_lateral", t))
            fleet.start_fault(fleet.vehicles["V03"], "wheel_sensor_dead", t)
            fleet.start_sensor_attack(fleet.vehicles["V10"], "odo_rollback", t)
        if i == 400:
            fleet.start_regional(fleet.vehicles["V14"], 2500, t, duration=120)
        fleet.tick(1.0, t, sink)
        for m in sink.buf:
            for ev in det.process(m, t + 0.1):
                if ev.get("type") == "challenge":
                    fleet.queue_challenge(ev, t)
                    continue
                out.append(ev)
                out += cor.process(ev, t + 0.1)
        sink.buf.clear()
        if i == 300:
            aud.request(det.vehicles["V25"])
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=int, default=600)
    ap.add_argument("--port", type=int, default=8097)
    ap.add_argument("--out", default=os.path.join(ROOT, "reports", "ui_smoke.png"))
    a = ap.parse_args()
    events = pipeline_events(a.seconds)
    kinds = {}
    for e in events:
        kinds[e.get("type")] = kinds.get(e.get("type"), 0) + 1
    print("pipeline events:", kinds)
    cfg = uvicorn.Config(B.app, port=a.port, log_level="warning")
    server = uvicorn.Server(cfg)
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.1)
    B.hub.kafka_status = "connected (test feed from the in-process pipeline)"
    for e in events:
        B.hub.push_threadsafe(e)
    time.sleep(2.0)

    from playwright.async_api import async_playwright

    async def browse():
        errors = []
        async with async_playwright() as p:
            br = await p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
            pg = await br.new_page(viewport={"width": 1500, "height": 950})
            pg.on("pageerror", lambda e: errors.append(str(e)))
            pg.on("console", lambda m: errors.append(m.text) if m.type == "error" and "tile" not in m.text
                  and "ERR_" not in m.text and "Failed to load resource" not in m.text else None)
            await pg.goto(f"http://127.0.0.1:{a.port}/")
            await pg.wait_for_timeout(4000)
            res = {}
            res["cars"] = await pg.inner_text("#c-cars")
            res["tickets_html"] = await pg.inner_text("#list-tickets")
            res["security"] = await pg.inner_text("#list-security")
            res["incidents"] = await pg.inner_text("#list-inc")
            res["status"] = await pg.inner_text("#conn-text")
            await pg.evaluate("""() => { const el = [...document.querySelectorAll('[data-vid="V25"]')][0];
                                         if (el) el.click(); }""")
            await pg.wait_for_timeout(800)
            res["detail_title"] = await pg.inner_text("#detail-title")
            res["audit_table"] = await pg.locator("table.audit").count()
            res["truth_lines"] = await pg.evaluate("() => document.querySelectorAll('path[stroke=\"#ffffff\"]').length")
            await pg.screenshot(path=a.out, full_page=False)
            await br.close()
        return res, errors
    res, errors = asyncio.run(browse())
    print(json.dumps(res, indent=1)[:3000])
    print("javascript errors:", errors)
    checks = {
        "cars rendered": int(res["cars"] or 0) >= 24,
        "maintenance ticket shown": "repair ticket" in res["tickets_html"],
        "attack in Security": "attack" in res["security"].lower() or "V25" in res["security"],
        "fleet incident shown": "spoofing" in res["incidents"].lower() or "jamming" in res["incidents"].lower(),
        "status chip set": bool(res["status"]),
        "V25 detail opens": "V25" in res["detail_title"],
        "trip audit table rendered": res["audit_table"] >= 1,
        "true track drawn": res["truth_lines"] >= 1,
        "no javascript errors": not errors,
    }
    for k, v in checks.items():
        print(f"  [{'PASS' if v else 'FAIL'}] {k}")
    server.should_exit = True
    sys.exit(0 if all(checks.values()) else 1)


if __name__ == "__main__":
    main()
