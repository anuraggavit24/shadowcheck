# ShadowCheck dashboard

Live operator screen for ShadowCheck. A small Python server (`bridge.py`) reads the detector's output
topic from Condense Kafka and pushes it to the browser over a WebSocket. The browser never sees Kafka
credentials, and the WebSocket is read-only.

What the screen shows:
- **Live map** of every car on the real roads, coloured by state (normal, degraded GPS, sensor fault, attack, data quality), with a short trail.
- **Security panel**: attack alerts only, with confidence, plain-language reasons and time to detect.
- **Maintenance panel**: sensor faults and data-quality issues, plus recently cleared alerts.
- **Car detail**: click any car or alert to see GPS speed vs wheel speed, distance from road, altitude difference, signal strength, HDOP, satellites, serving tower and OSNMA status.
- **Incidents panel**: placeholder until the fleet correlator exists.
- A banner when data stops arriving, and a banner whenever demo data is shown.

## Run on your laptop (Windows PowerShell)

```powershell
cd dashboard
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Try the UI with built-in fake data first (no Kafka needed):
$env:DEMO_FEED="1"; uvicorn bridge:app --port 8080
# open http://localhost:8080

# Then the real pipeline: set your Kafka details (same as the simulator uses)
$env:DEMO_FEED="0"
$env:KAFKA_BOOTSTRAP="host:port"
$env:KAFKA_USERNAME="..."
$env:KAFKA_PASSWORD="..."
$env:KAFKA_SECURITY_PROTOCOL="SASL_PLAINTEXT"
$env:KAFKA_SASL_MECHANISM="SCRAM-SHA-512"   # use whatever your simulator uses
uvicorn bridge:app --port 8080
```

Check `http://localhost:8080/health`: `source` should say `connected`, and `received` should keep
rising while the simulator runs. If `rejected` rises, the message format doesn't match: see below.

## Message types it reads

From the detector's output topic: `vehicle_state` (map + car detail), `alert` (Security / Maintenance,
with `signals_triggered` shown in plain language and the detector's `reason` sentence), and
`device_reset` (a reset while the car was under suspicion appears in Security; ordinary restarts are a
note under Maintenance). `challenge` messages are ignored. All field mapping is in `normalize()`.

## Run with Docker (for an always-on server)

```bash
docker build -t shadowcheck-dashboard .
docker run -d --restart unless-stopped -p 8080:8080 --env-file .env shadowcheck-dashboard
```

Put HTTPS in front of it (for example Caddy) before sharing the link. Never commit `.env`.

## Credits

Map data © OpenStreetMap contributors. Map tiles © CARTO. Map library: Leaflet 1.9.4 (BSD-2-Clause),
bundled in `static/vendor/leaflet/` so the page does not depend on a CDN.
