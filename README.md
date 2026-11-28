# ShadowCheck

**Real-time GPS spoofing and jamming detection for connected fleets, running on Condense.**

A spoofer can fake what a car's GPS receiver reports. It cannot fake the car's own wheels, gyro,
engine, fuel gauge, the cell towers the modem hears, or the other cars around it. ShadowCheck
checks every GPS fix against that "physical shadow" as the data streams in, explains every alert in
plain words, and separates three things a fleet must handle differently:

| Label | Means | Goes to |
|---|---|---|
| `suspected_attack` | the GPS is being lied to (spoofing, jamming) | **Security** |
| `sensor_fault` | something is broken (receiver, tyre, fuel leak) | **Maintenance** |
| `data_quality` | the message itself is bad | data team |

No new hardware: it runs on the data a connected fleet already streams. And because every position
it publishes carries a trust level, **every other Condense app (geofencing, billing, insurance,
delivery proof) can use positions it can trust**.

> All figures in this README are **measured on simulated data** (our own fleet simulator on real
> Pune roads). See [Limits](#limits-read-this).

---

## The pipeline on Condense

```
 attack console (phone, PIN) ──► control topic ──┐
                                                  ▼
 fleet simulator (24 cars, 4 real Pune routes) ──► telemetry ──► DETECTOR ──► alerts topic ──► DASHBOARD
                         ▲                                        │   ▲            │   ▲       (map, panels,
                         └──── challenges topic ◄─────────────────┘   │            ▼   │        incidents)
                               (car answers on the telemetry topic) ──┘       CORRELATOR
                                                                              (writes incidents back)
```

| Condense app | `COMPONENT` | Reads | Writes |
|---|---|---|---|
| simulator | `simulator` | challenges, control | telemetry |
| detector | `detector` | telemetry | alerts (+ challenges, optional trusted/quarantine) |
| correlator | `correlator` | alerts | alerts (incidents, upgrades, reports) |
| dashboard | `dashboard` | alerts | control (console commands) |

One Docker image for all four (`Dockerfile`, `docker/start.sh`); `COMPONENT` picks what runs.
Condense containers cannot reach pypi.org, so every Python package is installed offline from
`wheels/`. To save a service, set `RUN_CORRELATOR=true` on the detector and skip the correlator app.

---

## What it checks

**Per car** (`transforms/detector/detector.py`), every fix:

| Check | Compares | Catches |
|---|---|---|
| Position jump | GPS distance vs odometer | teleporting position |
| Dead reckoning | GPS track vs odometer + gyro heading | slow drift |
| Speed | GPS speed vs wheel speed | drift, freeze |
| Engine | GPS says moving, engine idling + wheels still | moving fake |
| Cell tower | GPS position vs the serving cell's coverage | far-away fakes |
| Signal pattern | C/N0 too strong and too flat | typical spoofer transmitter |
| Clock | message time vs server time | time spoofing |
| Stopped car | wheels + IMU still, GPS creeping or jumping | drift at a red light |
| Map / terrain | GPS off every road; altitude vs terrain (bridges/tunnels exempt) | lazy spoofers |
| Galileo OSNMA | a receiver that normally authenticates stops | spoofing on capable cars |
| Frozen / lost fix | position stuck while wheels turn; no fix | receiver faults |
| Tyres / fuel | thermal tyre model; fuel vs distance driven | leaks, punctures, siphoning |

Map, terrain and OSNMA only ever **add** evidence; they never alert alone and never switch a check off.

**Challenge-response** (`challenge.py`): when something looks wrong, and also at random so an attacker
can't tell when they're being checked, the server asks the car for readings it doesn't normally send
(neighbour cells with signal strength, odometer, wheel speed, an IMU burst). The answer comes over the
cellular channel, which a GNSS spoofer doesn't control; neighbour-cell signal strengths are converted
to distances and compared with where the GPS says the car is. A failed challenge upgrades a
"maintenance" alert to an attack. Cost controls: fleet-wide budget per minute, a reserve random checks
can't use, one open challenge per car, minimum gap and cap per car, escalation on inconclusive answers,
one retry on timeout. The request is identical whatever triggered it.

**Across the fleet** (`transforms/correlator/correlator.py`):
- **Regional spoof:** cars attacked at about the same time and place become **one incident** with an
  estimated transmitter area (their last trusted positions). If their reported positions collapse onto
  one point, that confirms one transmitter, many victims.
- **Suspected jamming:** several nearby cars losing GPS together is jamming, not several broken receivers.
  One car losing GPS stays a maintenance job.
- **Witnesses:** healthy cars near the zone that see nothing unusual. Only healthy cars count.
- **Label upgrade:** a GPS "fault" that turns out to be the start of an attack is re-attributed
  (time-to-correct-label is reported).
- **Tower handover:** when a car changes cells, its reported position must fit both cells.
- **Incident reports:** template always; written by an LLM when `LLM_API_KEY` is set (template fallback).
  Cost scales with incidents, not fleet size.

**Robustness:** malformed input never stops the service (fuzzed); buffered uploads after a coverage gap
don't look like a clock attack; a device or simulator restart rebuilds that car's state (a restart while
under suspicion is flagged); input is committed only after outputs are delivered; a faked "bad signal"
(high HDOP) no longer switches checks off unless the signal itself shows real multipath.

---

## Demo: the attack console

Open the dashboard, scan the QR code (or open `/console`), enter the PIN:

| Button | What you'll see |
|---|---|
| Jump / Drift / Freeze / Clock | the car turns red in Security with plain reasons and "caught N s after launch" |
| Stealth: slide / push sideways | slower on purpose; the car gets challenged; it may start in Maintenance and get upgraded |
| Spoof every car near it | one **regional incident** on the map: zone, estimated transmitter area, witnesses |
| Jam every car near it | one **suspected jamming** incident instead of several "broken GPS" jobs |
| **Same symptom, two causes** | two cars freeze at the same moment: the broken receiver goes to Maintenance, the spoofed one to Security |
| GPS antenna / receiver / tyre / fuel | Maintenance only, never Security |

Console safety: off unless `CONSOLE_PIN` is set; allow-listed commands only; rate-limited; 5 wrong PINs
lock a client, 30 wrong PINs from anyone lock the console for 10 minutes.

---

## Results (simulated data)

**Evaluation** (`tools/eval_detector.py`, 4 seeds, ~50 injected events each: attacks, regional, freeze,
clock, receiver faults, tyre and fuel leaks, bad data): **100% detected, 0 false alerts of any label.**

**Clean fleet stress** (`tools/clean_stress.py`, 192 vehicle-hours incl. urban multipath and ±3% tyre
odometer error): **0 false attacks, 1 false maintenance alert.**

**Red team** (`tools/redteam.py --challenges`, an attacker who knows the detector, 12 cars per row, 5 min):

| Attack | Caught | First label attack / fault | Reached attack label | Median time to catch |
|---|---|---|---|---|
| fast drift | 12/12 | 12 / 0 | 12/12 | 8 s |
| along-road slide 0.1 m/s | 6/12 | 6 / 0 | 6/12 | 41 s |
| along-road slide 0.3 m/s | 6/12 | 5 / 1 | 6/12 | 75 s |
| along-road slide 1.0 m/s | 11/12 | 8 / 3 | 10/12 | 63 s |
| sideways push 0.1 m/s | 8/12 | 8 / 0 | 8/12 | 87 s |
| sideways push 0.3 m/s | 10/12 | 9 / 1 | 10/12 | 120 s |
| sideways push 1.0 m/s | 12/12 | 10 / 2 | 11/12 | 41 s |
| drift + periodic hops 0.1–1.0 m/s | 12/12 (each rate) | 9–10 / 2–3 | 10–11/12 | 32–41 s |
| sideways 0.3 m/s + detector restart | 9/12 | 6 / 3 | 7/12 | 81 s |

**The slowest stealth attacks are still missed about half the time** (0.1 m/s ≈ 35 m in 5 min). That's
the honest frontier: a fake that slides along the real road at walking pace stays inside normal
sensor error for minutes.

**Acceptance tests** (`tools/acceptance.py`, pass/fail, exit code 1 on failure): fuzzing, outages of
10/60/600 s, consumer backlog, clock attack around outages, delivery gate, forged restart, HDOP
evasion, correlator (regional, jamming, clean fleet), challenge loop and budget, "same symptom, two
causes", fuel leak, console allow-list, simulator restart, evaluation. All pass.

---

## Limits (read this)

- **Simulated data.** Our simulator generates both the attacks and the normal noise. Numbers show the
  logic works against that model, not accuracy on real vehicles. Next step: replay the public Oligeri
  et al. (2022) connected-car GPS + cellular dataset.
- **Synthetic cell towers.** Tower positions are generated along the routes (real data: OpenCelliD).
  The challenge loop's signal-strength ranging uses a path-loss model with 2 dB noise; real-world
  shadowing (6–8 dB) is much worse, so challenges resolve hundreds of metres, not tens.
- **Simulator choices that help detection** (disclosed): stationary Doppler speed noise 0.05 m/s (a
  receiver-datasheet figure; real receivers need "static hold" configured); satellite count changes
  about every 25 s; 40% of cars OSNMA-capable (an assumption about receiver adoption).
- **Stop checks at fleet scale.** The stopped-car test targets ~1 false trigger per 10,000 stops, a
  design target, not measured. At 10,000 cars that's dozens of triggers per hour; in production it
  should need a second signal before alerting.
- **Degraded-signal budget.** Checks pause for at most 180 s per 5 min of signal-confirmed multipath.
  An attacker who fakes realistic multipath (low, noisy C/N0 *and* high HDOP) gets that window.
- **Transport and identity.** Condense's Kafka endpoint is SASL_PLAINTEXT (locations unencrypted on the
  wire); messages are not signed per device, so anyone with write access to the telemetry topic could
  impersonate a car. A compromised telematics unit (which controls the CAN data too) is out of scope.
- **State is in memory.** A detector restart re-learns each car (60 s warm-up).

---

## Run it locally (Windows PowerShell)

```powershell
python -m venv .venv; .venv\Scripts\Activate.ps1
pip install -r requirements.txt

# tests (no Kafka needed)
python tools\acceptance.py --world data\world
python tools\redteam.py --world data\world --challenges

# the pipeline against Condense Kafka: put KAFKA_* and topic names in .env (never commit it)
python simulator\shadowcheck_sim.py --world data\world          # type: attack V07 jump
python transforms\detector\main.py
python transforms\correlator\main.py
cd dashboard; $env:CONSOLE_PIN="your-pin"; uvicorn bridge:app --port 8080
```

## Deploy on Condense

1. Kafka panel → create topics (prefix `team-sentinel_`): `shadowcheck-telemetry`, `shadowcheck-alerts`,
   `shadowcheck-challenges`, `shadowcheck-control`.
2. Applications → create from this GitHub repo → publish (simulator: Input Connector; detector and
   correlator: Transform; dashboard: with **Expose HTTP(s)** on port 8080).
3. Deploy each with its ENV file from `deploy/` (`shadowcheck_<app>_envs.json`), entering the Kafka
   password (and console PIN) in Condense only.
4. Open the dashboard URL + `/health`: `source` should say `connected`, `vehicles` 24.

## Message types (alerts topic)

`vehicle_state` (every fix: position, trust, health, OSNMA, challenge state) · `alert` (label opens,
repeats every 15 s, clears) · `device_reset` · `challenge_result` · `incident` · `label_upgrade` ·
`fleet_evidence` · `incident_report`. Optional topics: `trusted_location` (position + trust for other
apps), `quarantine` (raw telemetry from suspect cars).

## Credits and licences

- Map data © OpenStreetMap contributors (ODbL). Routes: OSRM. Elevation: Copernicus DEM via Open-Meteo.
- Map tiles © CARTO. Map library: Leaflet 1.9.4 (BSD-2-Clause). QR codes: qrcode-generator (MIT).
  Both bundled in `dashboard/static/vendor/`.
- Ideas we build on: Oligeri et al. 2022 (cellular data to detect GPS spoofing on cars);
  Crowd-GPS-Sec (IEEE S&P 2018) and Tippenhauer et al. (one spoofer, many receivers); Narain et al.
  2019 (road-following attacks on GPS + IMU, the same loophole our red team found); Galileo OSNMA
  (operational since July 2025); ESA AutoTrust (closest prior work).
- **AI disclosure:** this project was built with substantial help from an AI assistant (Anthropic's
  Claude) for code, tests and review. The team designed, directed, tested and is responsible for it.
