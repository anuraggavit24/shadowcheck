#!/bin/sh
# Picks which ShadowCheck component this container runs. No application logic here.
set -eu

COMPONENT="${COMPONENT:-}"

# Non-secret settings only, so the Condense logs show what the app was given. The password is never printed.
echo "[shadowcheck] component=${COMPONENT:-<unset>}" \
     "bootstrap=${KAFKA_BOOTSTRAP_SERVERS:-${KAFKA_BOOTSTRAP:-<unset>}}" \
     "user=${KAFKA_USERNAME:-<unset>}"

case "$COMPONENT" in
  simulator)
    # Fleet driving with random events. stdin is closed on purpose: the terminal command reader exits
    # and the fleet keeps running; commands arrive through CONTROL_TOPIC instead.
    cd /app/simulator
    exec python shadowcheck_sim.py \
      --world /app/data/world \
      --auto-rate "${AUTO_RATE:-0.002}" \
      --gt-out /tmp/ground_truth.jsonl \
      --towers-out /tmp/towers.csv \
      < /dev/null
    ;;
  detector)
    # Runs from its own folder so world/ and towers.csv resolve.
    cd /app/transforms/detector
    exec python main.py
    ;;
  correlator)
    # Fleet correlator: reads the detector's output, writes incidents back to it.
    cd /app/transforms/correlator
    exec python main.py
    ;;
  dashboard)
    cd /app/dashboard
    # --no-proxy-headers: the bridge itself decides whether X-Forwarded-For is trusted (TRUST_PROXY);
    # uvicorn's own rewriting would let a local client pick its address and dodge the PIN lockout
    exec python -m uvicorn bridge:app --host 0.0.0.0 --port "${PORT:-8080}" --no-proxy-headers
    ;;
  *)
    echo "[shadowcheck] COMPONENT must be simulator, detector, correlator or dashboard" >&2
    exit 1
    ;;
esac
