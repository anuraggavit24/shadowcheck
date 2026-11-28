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

## If fields don't show up

All field names live in one function, `normalize()` in `bridge.py`. It tries several common names for
each field (for example `vehicle_id`, `vehicle`, `vid`). If a value shows "not reported" in the car
detail, add the detector's real field name to the matching list there.

## Run with Docker (for an always-on server)

```bash
docker build -t shadowcheck-dashboard .
docker run -d --restart unless-stopped -p 8080:8080 --env-file .env shadowcheck-dashboard
```

Put HTTPS in front of it (for example Caddy) before sharing the link. Never commit `.env`.

## Credits

Map data © OpenStreetMap contributors. Map tiles © CARTO. Map library: Leaflet.
