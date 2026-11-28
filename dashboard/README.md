# ShadowCheck dashboard

Live operator screen for ShadowCheck. A small Python server (`bridge.py`) reads the detector's output
topic from Condense Kafka and pushes it to the browser over a WebSocket. The browser never sees Kafka
credentials, and the WebSocket is read-only.

What the screen shows:
- **Live map** of every car on the real roads, coloured by state (normal, degraded GPS, sensor fault, attack, data quality), with a short trail.
- **Security panel**: attack alerts only, with confidence, plain-language reasons and time to detect.
- **Maintenance panel**: sensor faults and data-quality issues, plus recently cleared alerts.
- **Car detail**: click any car or alert to see GPS speed vs wheel speed, distance from road, altitude difference, signal strength, HDOP, satellites, serving tower and OSNMA status.
- **Fleet incidents**: regional spoofing and jamming as one incident each, with the zone, estimated
  transmitter area, healthy witness cars and the incident report.
- **Attack console** (`/console`, QR code on the dashboard): launch attacks and faults from a phone.
  Off unless `CONSOLE_PIN` is set; allow-listed commands, rate limits, PIN lockout.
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

From the alerts topic: `vehicle_state`, `alert`, `device_reset`, `challenge_result` (detector) and
`incident`, `label_upgrade`, `fleet_evidence`, `incident_report` (correlator). All field mapping is in
`normalize()`.

## Run with Docker

The repo's root `Dockerfile` builds one image for all ShadowCheck apps; run it with
`COMPONENT=dashboard` (see the main README). Put HTTPS in front of it before sharing the link.

## Credits

Map data © OpenStreetMap contributors. Map tiles © CARTO. Map library: Leaflet 1.9.4 (BSD-2-Clause),
bundled in `static/vendor/leaflet/` so the page does not depend on a CDN. QR codes:
qrcode-generator (MIT), bundled in `static/vendor/qrcode/`.
