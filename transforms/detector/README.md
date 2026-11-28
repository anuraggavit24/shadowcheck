# shadowcheck-detector

Condense custom transform. Reads vehicle telemetry, checks every GPS fix against the
vehicle's physical "shadow" (odometer + IMU dead reckoning, wheel speed, serving cell
tower, GNSS signal statistics, clock, tyre thermal model) and publishes:

| type                 | when                         | purpose                                   |
|----------------------|------------------------------|-------------------------------------------|
| `vehicle_state`      | every telemetry message      | live map + input for the fleet correlator |
| `alert`              | label opens / every 15 s / clears | `suspected_attack`, `sensor_fault`, `data_quality` |
| `challenge_response` | forwarded unchanged          | consumed by the correlator                |

## Real-world data (map matching + terrain)

Run once from the repo root, on a machine with internet:

```powershell
python tools\fetch_world.py
```

It writes `data/world/` (real OSRM routes, OpenStreetMap roads, Copernicus terrain grid, towers)
and copies `roads.json`, `elevation.json`, `towers.csv` into `transforms/detector/world/`.
Without these files the simulator uses built-in straight routes and the detector skips the
`off_road` and `altitude_mismatch` checks.

Attribution: map data (c) OpenStreetMap contributors (ODbL); routing by OSRM; elevation from
Copernicus DEM via Open-Meteo.

## Run locally (against Kafka)

```powershell
cd transforms\detector
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env    # fill in KAFKA_* values
# PowerShell: load .env into the session, then run
Get-Content .env | Where-Object { $_ -match '^\s*[^#].*=' } | ForEach-Object { $k,$v = $_ -split '=',2; Set-Item "env:$k" $v }
python main.py
```

## Deploy on Condense

Build from this folder's `Dockerfile`. Set the variables from `.env.example` in the
application's ENVs panel (password as a secret). Keep replicas at 1: per-vehicle history
lives in memory.

## Offline evaluation

```powershell
python tools\eval_detector.py --episodes 10 --seed 7
```
