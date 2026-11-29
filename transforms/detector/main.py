"""
ShadowCheck detector - Condense custom transform entry point.

Reads vehicle telemetry, runs per-vehicle consistency checks (detector.py) and the
challenge-response loop (challenge.py), and publishes vehicle_state, alert, device_reset,
challenge_result (main output), challenge (to the vehicles), and optionally trusted_location
and quarantine events. With RUN_CORRELATOR=true the fleet correlator runs in the same process
on the detector's own output (saves a Condense service); otherwise run it as its own app.
All configuration comes from environment variables - see README / .env.example.
"""

import asyncio
import json
import os
import signal
import sys
import time

try:  # local runs: read .env next to this file (on Condense, ENVs come from the panel)
    from dotenv import load_dotenv
    load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))
except ImportError:
    pass

import random

from audit import TripAuditor
from challenge import ChallengeManager
from detector import Detector, load_towers
from sensors import SensorAuth
from transport import make_transport
from world import Dem, RoadIndex, find_world_dir


DEST = {"challenge": "challenge", "trusted_location": "trusted", "quarantine": "quarantine"}
MAX_MSG_BYTES = int(os.getenv("MAX_MSG_BYTES", "65536"))


async def run(stop=None):
    """stop: optional asyncio.Event to end the loop (tests); otherwise SIGINT/SIGTERM do."""
    here = os.path.dirname(os.path.abspath(__file__))
    world = find_world_dir(here)
    towers_path = os.getenv("TOWERS_CSV") or (os.path.join(world, "towers.csv")
                                              if os.path.exists(os.path.join(world, "towers.csv"))
                                              else os.path.join(here, "towers.csv"))
    towers = load_towers(towers_path)
    roads = RoadIndex.load(os.path.join(world, "roads.json"))
    dem = Dem.load(os.path.join(world, "elevation.json"))
    structures = RoadIndex.load(os.path.join(world, "structures.json"))
    print(f"[detector] world: towers={len(towers)} from {os.path.basename(os.path.dirname(towers_path))}/, "
          f"roads={'%d segments' % len(roads.segs) if roads else 'none'}, "
          f"terrain={'yes' if dem else 'none'}, "
          f"bridges/tunnels={'%d segments' % len(structures.segs) if structures else 'none'}", flush=True)
    log = lambda s: print(s, flush=True)                                   # noqa: E731
    challenges = None
    if os.getenv("CHALLENGES", "on").lower() not in ("off", "false", "0"):
        challenges = ChallengeManager(
            towers, budget_per_min=float(os.getenv("CHALLENGE_BUDGET_PER_MIN", "6")),
            spot_every_s=float(os.getenv("SPOT_CHECK_EVERY_S", "600")), rng=random.Random(), log=log)
    # signed sensors: the shared fleet secret (Condense Password ENV). Unset = unsigned fleet (checks off).
    auth = SensorAuth(os.getenv("SENSOR_KEY_SECRET") or None)
    auditor = None
    if os.getenv("AUDITS", "on").lower() not in ("off", "false", "0"):
        auditor = TripAuditor(towers, random_every_s=float(os.getenv("AUDIT_RANDOM_EVERY_S", "900")),
                              rng=random.Random(), log=log)
        hmap = os.path.join(world, "handover_map.json")
        if os.path.exists(hmap):
            try:
                with open(hmap) as f:
                    auditor.load(json.load(f))
                print(f"[detector] handover map: {len(auditor.spots)} tower pairs from {hmap}", flush=True)
            except (OSError, ValueError, KeyError) as e:
                print(f"[detector] handover map unreadable ({e}); learning from live traffic only", flush=True)
    print(f"[detector] sensor signatures: {'verified' if auth.enabled else 'off (SENSOR_KEY_SECRET unset)'}; "
          f"trip audits: {'on' if auditor else 'off'}", flush=True)
    det = Detector(towers, log=log, roads=roads, dem=dem, structures=structures,
                   emit_trusted=bool(os.getenv("TRUSTED_TOPIC") or os.getenv("TRUSTED_SUBJECT")),
                   emit_quarantine=bool(os.getenv("QUARANTINE_TOPIC") or os.getenv("QUARANTINE_SUBJECT")),
                   challenges=challenges, auth=auth if auth.enabled else None, auditor=auditor,
                   absent=os.getenv("ABSENT_SENSORS", ""))
    if det.absent:
        print(f"[detector] fleet sensor profile: absent = {sorted(det.absent)}", flush=True)
    correlator = None
    if os.getenv("RUN_CORRELATOR", "false").lower() in ("1", "true", "yes", "on"):
        sys.path.insert(0, os.path.join(here, "..", "correlator"))
        from correlator import Correlator                                  # noqa: E402
        correlator = Correlator(towers, log=log)
        print("[detector] fleet correlator running in-process", flush=True)
    transport = make_transport()
    await transport.start()
    print(f"[detector] started: {transport.describe()}; {len(towers)} towers", flush=True)

    publish_state = os.getenv("PUBLISH_VEHICLE_STATE", "true").lower() != "false"
    stop = stop or asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, RuntimeError):
            pass  # Windows local runs: Ctrl+C raises KeyboardInterrupt instead

    last_stats = time.time()
    bad_json = 0
    oversized = 0
    exit_code = 0
    while not stop.is_set():
        batch = await transport.fetch()
        errors_before = transport.delivery_errors
        for inc in batch:
            now = time.time()
            if len(inc.data) > MAX_MSG_BYTES:          # a telemetry message is ~1 KB; refuse giant payloads
                oversized += 1
                continue
            try:
                msg = json.loads(inc.data)
            except Exception:                          # noqa: BLE001 - bad bytes, bad JSON, too deep
                bad_json += 1
                continue
            events = det.process(msg, now)             # never raises
            if correlator is not None:
                for ev in list(events):
                    events += correlator.process(ev, now)
            for ev in events:
                if ev.get("type") == "vehicle_state" and not publish_state:
                    continue
                dest = DEST.get(ev.get("type"), "main")
                key = str(ev.get("vehicle_id", "")).encode()
                await transport.publish(dest, key, json.dumps(ev).encode())
                if ev.get("type") == "device_reset":
                    print(f"[reset] {ev['vehicle_id']} {ev['reason']} seq {ev['previous_seq']}->{ev['seq']}"
                          f"{' SUSPICIOUS' if ev['suspicious'] else ''}", flush=True)
                if ev.get("type") == "challenge_result" and ev["result"] != "passed":
                    print(f"[challenge] {ev['vehicle_id']} {ev['result']} ({ev['trigger']}): {ev['detail']}",
                          flush=True)
                if ev.get("type") == "incident":
                    print(f"[incident] {ev['incident_id'][:8]} {ev['kind']} {ev['state']} "
                          f"vehicles={ev['vehicles']}", flush=True)
                if ev.get("type") == "trip_audit" and ev.get("verdict") != "consistent":
                    print(f"[audit] {ev['vehicle_id']} {ev['verdict']} {ev['diagnosis']}: {ev['summary']}",
                          flush=True)
                if ev.get("type") == "maintenance_ticket":
                    print(f"[ticket] {ev['vehicle_id']} {ev.get('state')} {ev.get('component')}: "
                          f"{ev.get('action')}", flush=True)
                if ev.get("type") == "alert":
                    print(f"[alert] {ev['vehicle_id']} {ev['label']} {ev['state']} "
                          f"conf={ev['confidence']} {ev['signals_triggered']}", flush=True)
        if batch:
            # at-least-once: the input is committed only after every output derived from it
            # is confirmed by the broker. While the broker is down we wait here (and stop
            # consuming); if it finally rejects an output we exit WITHOUT committing, so the
            # platform restarts us and the batch is processed again.
            waited = 0.0
            while (remaining := await transport.flush(5.0)) > 0 and not stop.is_set():
                waited += 5.0
                print(f"[detector] waiting for broker: {remaining} outputs undelivered ({waited:.0f}s)",
                      flush=True)
            if transport.delivery_errors > errors_before or remaining > 0:
                print(f"[detector] {transport.delivery_errors - errors_before} outputs rejected by the broker; "
                      f"exiting without committing this batch so it is re-read after restart", flush=True)
                exit_code = 1
                break
            for inc in batch:
                await inc.ack()
        if time.time() - last_stats >= 10:
            s = det.stats
            print(f"[detector] in={s['in']} telemetry={s['telemetry']} dup={s['duplicates']} "
                  f"invalid={s['invalid']} late={s['late']} resets={s['resets']} errors={s['errors']} "
                  f"alerts={s['alerts']} fwd={s['forwarded']} bad_json={bad_json} oversized={oversized} "
                  f"delivery_errors={transport.delivery_errors} vehicles={len(det.vehicles)}"
                  + (f" challenges={challenges.stats['sent']} (spot {challenges.stats['spot']}, "
                     f"failed {challenges.stats['failed']}, budget {challenges.tokens:.1f})" if challenges else ""),
                  flush=True)
            last_stats = time.time()
    if exit_code == 0:
        await transport.close()
    elif hasattr(transport, "consumer"):
        transport.consumer.close()     # commits only offsets of batches that were fully delivered
    print("[detector] stopped", flush=True)
    return exit_code


if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(run()))
    except KeyboardInterrupt:
        pass
