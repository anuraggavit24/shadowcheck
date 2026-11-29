"""
ShadowCheck correlator - Condense custom transform entry point.

Reads the detector's output topic (vehicle_state, alert, challenge_result, device_reset) and
publishes incident, label_upgrade, fleet_evidence and incident_report events. By default it
writes back to the same topic (the dashboard reads one topic); it ignores its own event types.
Uses the detector's transport (Kafka or NATS), so the same ENV names apply:
  INPUT_TOPIC=<alerts topic>  OUTPUT_TOPIC=<alerts topic>  CONSUMER_GROUP=<own group>
Optional: LLM_API_KEY (incident reports by an LLM; template otherwise), LLM_MODEL, TOWERS_CSV.
"""
import asyncio
import json
import os
import signal
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "detector"))

try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(HERE, ".env"))
except ImportError:
    pass

from correlator import Correlator                       # noqa: E402
from detector import load_towers                        # noqa: E402
from world import find_world_dir                        # noqa: E402
from transport import make_transport                    # noqa: E402


async def run(stop=None):
    det_dir = os.path.join(HERE, "..", "detector")
    world = find_world_dir(HERE)
    towers_path = os.getenv("TOWERS_CSV") or (os.path.join(world, "towers.csv")
                                              if os.path.exists(os.path.join(world, "towers.csv"))
                                              else os.path.join(det_dir, "towers.csv"))
    towers = load_towers(towers_path)
    cor = Correlator(towers, log=lambda s: print(s, flush=True))
    transport = make_transport()
    await transport.start()
    print(f"[correlator] started: {transport.describe()}; {len(towers)} towers; "
          f"reports: {'LLM + template' if cor.llm_key else 'template'}", flush=True)
    stop = stop or asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, RuntimeError):
            pass
    last_stats, exit_code = time.time(), 0
    while not stop.is_set():
        batch = await transport.fetch()
        errors_before = transport.delivery_errors
        for inc in batch:
            try:
                ev = json.loads(inc.data)
            except Exception:                            # noqa: BLE001
                continue
            for out in cor.process(ev, time.time()):
                await transport.publish("main", str(out.get("vehicle_id") or "").encode(),
                                        json.dumps(out).encode())
                if out["type"] == "incident":
                    print(f"[incident] {out['incident_id'][:8]} {out['kind']} {out['state']} "
                          f"vehicles={out['vehicles']} witnesses={len(out['witnesses'])}", flush=True)
                elif out["type"] == "label_upgrade":
                    print(f"[upgrade] {out['vehicle_id']} sensor_fault -> suspected_attack "
                          f"({out['upgraded_after_s']}s later)", flush=True)
        if batch:
            while (remaining := await transport.flush(5.0)) > 0 and not stop.is_set():
                print(f"[correlator] waiting for broker: {remaining} undelivered", flush=True)
            if transport.delivery_errors > errors_before or remaining > 0:
                print("[correlator] outputs rejected; exiting without committing", flush=True)
                exit_code = 1
                break
            for inc in batch:
                await inc.ack()
        if time.time() - last_stats >= 10:
            s = cor.stats
            print(f"[correlator] in={s['in']} incidents={s['incidents']} upgrades={s['upgrades']} "
                  f"handover={s['handover_checks']}/{s['handover_failed']} failed reports={s['reports']} "
                  f"llm={s['llm_reports']} errors={s['errors']}", flush=True)
            last_stats = time.time()
    if exit_code == 0:
        await transport.close()
    elif hasattr(transport, "consumer"):
        transport.consumer.close()
    return exit_code


if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(run()))
    except KeyboardInterrupt:
        pass
