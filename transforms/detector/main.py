"""
ShadowCheck detector - Condense custom transform entry point.

Reads vehicle telemetry, runs per-vehicle consistency checks (detector.py) and
publishes vehicle_state, alert and forwarded challenge_response events.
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

from detector import Detector, load_towers
from transport import make_transport
from world import Dem, RoadIndex


async def run(stop=None):
    """stop: optional asyncio.Event to end the loop (tests); otherwise SIGINT/SIGTERM do."""
    here = os.path.dirname(os.path.abspath(__file__))
    world = os.getenv("WORLD_DIR", os.path.join(here, "world"))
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
    det = Detector(towers, log=lambda s: print(s, flush=True), roads=roads, dem=dem, structures=structures)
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
    exit_code = 0
    while not stop.is_set():
        batch = await transport.fetch()
        errors_before = transport.delivery_errors
        for inc in batch:
            now = time.time()
            try:
                msg = json.loads(inc.data)
            except Exception:                          # noqa: BLE001 - bad bytes, bad JSON, too deep
                bad_json += 1
                continue
            for ev in det.process(msg, now):           # never raises
                if ev.get("type") == "vehicle_state" and not publish_state:
                    continue
                dest = "challenge" if ev.get("type") == "challenge" else "main"
                key = str(ev.get("vehicle_id", "")).encode()
                await transport.publish(dest, key, json.dumps(ev).encode())
                if ev.get("type") == "device_reset":
                    print(f"[reset] {ev['vehicle_id']} {ev['reason']} seq {ev['previous_seq']}->{ev['seq']}"
                          f"{' SUSPICIOUS' if ev['suspicious'] else ''}", flush=True)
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
                  f"alerts={s['alerts']} fwd={s['forwarded']} bad_json={bad_json} "
                  f"delivery_errors={transport.delivery_errors} vehicles={len(det.vehicles)}", flush=True)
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
