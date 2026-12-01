# ShadowCheck

**Live GPS-spoofing and jamming detection for connected fleets, built on Condense.**
Team Sentinel · Configure 2026 (Condense × Bosch MPS)

A spoofer can fake what a car's GPS receiver reports. It cannot easily fake the car's own wheels, gyro,
engine, fuel gauge, the cell towers its modem hears, or the other cars around it. ShadowCheck checks every
GPS fix against those signals as the data streams in, explains each alert in plain words, and sorts every
problem into the team that should handle it:

| Label | What it means | Goes to |
|---|---|---|
| `suspected_attack` | the GPS is being lied to (spoofing or jamming) | **Security** |
| `sensor_fault` | something is broken (receiver, tyre, fuel leak) | **Maintenance** (with a repair ticket) |
| `data_quality` | the message itself is bad | Data team |

It needs no new hardware: it uses the data a connected fleet already streams. Every position it publishes
also carries a trust level, so other Condense apps (geofencing, billing, insurance, delivery proof) can use
positions they can trust.

---

## For judges: check it in 2 minutes

| | |
|---|---|
| **Live dashboard** | https://app.condense.io/cd110226-4ad6-49b0-9fe5-26ec8a925289/ (keep the final `/`; no login) |
| **Attack console** | the same link with `console` added at the end (no PIN) |
| **Health check** | the same link with `health` added: `source` should say `connected`, `vehicles` 24 |
| **Video (1:50)** | https://youtu.be/HwxP5e5oFEU |
| **Condense build** | 3 apps: `shadowcheck-simulator` (Input), `shadowcheck-detector` (Transform), `shadowcheck-dashboard` (Output, HTTPS 8080) |

1. Open the dashboard. 24 simulated cars drive on real Pune roads. Green = normal.
2. Open the console. Pick a car, click **Jump far away**. The car turns red under *Security* with plain reasons and "caught N s after launch".
3. Pick another car, click **Gyro drifts** (under *Break a sensor*). It goes to *Maintenance* with a repair ticket, never *Security*.
4. Everything resets by itself 3 minutes after the last attack. **Clear everything** resets at once.

---

## What is real and what is simulated

Please read this before the numbers. We keep these two things apart on purpose.

| | Data | Where it runs |
|---|---|---|
| **Live demo** | 24 simulated cars on 4 real Pune routes (our own simulator creates both the attacks and the noise) | Through Kafka on Condense: simulator → detector → dashboard |
| **Real-data tests** | Public recordings: VAARA (real jamming/spoofing at Jammertest 2024), Oligeri et al. (clean driving, Doha), comma2k19 (clean highway with real wheel speeds and IMU) | Offline replay on a laptop (`tools/replay_real.py`), not through Condense |

**Key results at a glance**

| Test | Result |
|---|---|
| Real over-the-air attacks (VAARA, 13.2 h outside test windows) | jamming **4 of 5** windows caught; spoofing **10 of 12** (6 as attack, 4 as sensor fault) |
| Real clean driving, no wheels (Oligeri, 5.5 h) | **0 false alarms**; 50 km jump caught 15/26; 1 km jump and slow drift **0/26** |
| Real clean highway with wheels + IMU (comma2k19, about 6.7 vehicle-hours) | about **9 to 10 false `sensor_fault` alerts per vehicle-hour** (our main known weakness, see [Limits](#limits-read-this)) |
| Simulated fleet, clean (336 vehicle-hours) | 0 false attack labels, 0 false repair tickets, 4 false `sensor_fault` episodes |
| Red team (59 attack scenarios, simulated) | 0 false flags on 2,124 clean-car checks; detection per scenario group below |
| Speed (one CPU core) | about 3,000 messages/s; p50 latency 0.3 ms, p99 0.5–0.6 ms |

The real-data thresholds were tuned on these same recordings, so they are a first calibration, not a held-out result.

---

## How it runs on Condense

```
 attack console ──►  control topic ──┐
                                      ▼
 fleet simulator (24 cars) ──► telemetry ──► DETECTOR ──► alerts topic ──► DASHBOARD
                       ▲                        │   ▲           (map, incidents, console)
                       └── challenges topic ◄───┘   │
                           (car answers on the telemetry topic)
```

| Condense app | Type | Reads | Writes |
|---|---|---|---|
| simulator (`COMPONENT=simulator`) | Input | challenges, control | telemetry |
| detector (`COMPONENT=detector`, `RUN_CORRELATOR=true`) | Transform | telemetry | alerts, challenges |
| dashboard (`COMPONENT=dashboard`) | Output, Expose HTTP(s) 8080 | alerts | control (console commands) |

Topics (team prefix `team-sentinel_`): `shadowcheck-telemetry`, `shadowcheck-alerts`, `shadowcheck-challenges`, `shadowcheck-control`.

- One Docker image serves every app; the `COMPONENT` variable chooses what runs (`Dockerfile`, `docker/start.sh`).
- Condense containers cannot reach pypi.org, so all Python packages install offline from `wheels/`.
- The detector includes the fleet correlator (`RUN_CORRELATOR=true`). To run it as its own fourth app, set `COMPONENT=correlator` and `RUN_CORRELATOR=false`.
- Secrets (Kafka password, `SENSOR_KEY_SECRET`) are Condense Password variables, never in the repo.

---

## How detection works

**Per car, on every GPS fix** (`transforms/detector/detector.py`):

| Check | Compares | Catches |
|---|---|---|
| Position jump | GPS distance vs wheel odometer | a teleporting position |
| Dead reckoning | GPS track vs odometer + gyro heading | slow drift |
| Speed | GPS speed vs wheel speed | drift, freeze |
| Engine | GPS says moving, engine idling and wheels still | a "moving" fake |
| Cell tower | GPS position vs the serving cell's coverage | far-away fakes |
| Cell signal | signal strength of the serving cell vs GPS distance to that tower | forged cell data, far-away fakes |
| Signal pattern | satellite signal (C/N0) too strong and too flat | a typical spoofer transmitter |
| Clock | message time vs server time | time spoofing |
| Stopped car | wheels and IMU still, GPS creeping or jumping | drift at a red light |
| Map / terrain | GPS off every road; altitude vs terrain (bridges and tunnels exempt) | lazy spoofers |
| Galileo OSNMA | a receiver that normally authenticates stops | spoofing on capable cars |
| Frozen / lost fix | position stuck while wheels turn; no fix | receiver faults |
| Tyres / fuel | thermal tyre model; fuel vs distance driven | leaks, punctures, siphoning |
| Physics of the readings | odometer never runs backwards; tyre pressure cannot jump 3 psi in a second; fuel cannot rise while driving | forged or broken sensors |
| Receiver gain (AGC) | gain vs the car's own level | jamming, high-power spoofers |
| Constellations | which of GPS / Galileo / GLONASS / BeiDou still contribute | band-selective jamming (at Jammertest GPS and Galileo vanished while BeiDou kept the fix) |
| Network position | GPS vs cell/Wi-Fi position | gross jumps (5 km or more) |

Map, terrain and OSNMA only add evidence. They never alert alone and never switch a check off.

**Signed sensors** (`sensors.py`): wheel speed, odometer, RPM, fuel and tyres each carry an HMAC and a freshness
counter. A reading changed after signing, or an old message replayed, is caught at once. A valid signature proves
the reading left the sensor unchanged, not that the sensor told the truth.

**Maintenance** (`maintenance.py`): a broken sensor (frozen value, or disagreeing with the others) is recognised
within seconds, gets a repair ticket (component, severity, action, evidence), and is left out of the security
checks until fixed, so a broken part cannot cause a fake attack.

**Challenge-response** (`challenge.py`): when something looks wrong, and also at random so an attacker cannot tell
when they are being checked, the server asks the car for readings it does not normally send (neighbour cells with
signal strength, odometer, wheel speed, an IMU burst). The answer comes over the cellular channel, which a GNSS
spoofer does not control. Answers are signed with a single-use challenge id; a failure counts only when a second
challenge about 15 s later also fails. A failed challenge upgrades a Maintenance alert to an attack. A fleet-wide
budget keeps the cost down.

**Trip audit** (`audit.py`): for a car's recent trip, each segment is checked from independent sources (odometer,
wheel distance, learned road length, GPS track, arrival time, fuel, tyre heat, where the car handed over between
towers). The diagnosis says who disagrees with whom: GPS against everything else means spoofing; one vehicle sensor
against the rest means a sensor fault. An audit never alerts alone; the log is hash-chained.

**Across the fleet** (`transforms/correlator/correlator.py`):
- **Regional spoof:** cars attacked at about the same time and place become one incident with an estimated transmitter area. If their reported positions collapse onto one point, that confirms one transmitter, many victims.
- **Suspected jamming:** several nearby cars losing GPS together is jamming, not several broken receivers.
- **Witnesses:** healthy cars near the zone that see nothing unusual.
- **Label upgrade:** a GPS "fault" that turns out to be the start of an attack is re-labelled.
- **Incident reports:** template always; written by an LLM when `LLM_API_KEY` is set.

---

## The attack console

Open `/console` (or scan the QR code on the dashboard). Allow-listed commands only, 12 per minute per client, and an
automatic `clear all` 3 minutes (`AUTO_RESET_S=180`) after the last attack. The console says "delivered" only once the
broker has confirmed the command. There is no PIN, so stop the dashboard app after judging.

| Button | What you see |
|---|---|
| Jump / Drift / Freeze / Clock | the car turns red in Security with reasons and "caught N s after launch" |
| Stealth: slide / push sideways | slower on purpose; the car gets challenged; it may start in Maintenance and be upgraded |
| Spoof every car near it | one regional incident on the map: zone, transmitter area, witnesses |
| Jam every car near it | one suspected-jamming incident instead of several "broken GPS" jobs |
| Same symptom, two causes | two cars freeze at once: the broken receiver goes to Maintenance, the spoofed one to Security |
| GPS antenna / receiver / tyre / fuel / wheel / odometer / gyro / RPM | Maintenance with a repair ticket, never Security |
| Plan a trip | car V25 drives your route; the dashboard draws the simulator's true track as a dashed line (the detector never sees it) |
| Attack the car's own sensors | forged at the source (valid signatures): caught by physics or flagged as a broken sensor |
| Audit this car now | a trip-audit card in the car's detail panel |

---

## Results in detail

### Real data
Full report: [`reports/ROUND5_REALDATA_REPORT.md`](reports/ROUND5_REALDATA_REPORT.md). Adapters: `tools/realdata/`. Replay: `tools/replay_real.py`. Results: `reports/realdata/`.

| Dataset | What it is | Result |
|---|---|---|
| [VAARA](https://github.com/UniVaasaDigiEco/VAARA) (Jammertest 2024, Norway) | real over-the-air jamming and spoofing; 7 phone recordings, 13.2 h outside test windows | jamming **4/5** (all as attack); spoofing **10/12** (6 attack, 4 sensor fault). Before the real-data checks were added: 0/5 and 6/12. 7 security alerts outside logged windows (3 within 8 min of a window) |
| [Oligeri et al.](https://github.com/cri-lab-hbku/gps-spoofing-detection-cellular) (Doha) | clean driving, GPS + cells only, 5.5 h | **0 false alarms**; 50 km jump 15/26; **1 km jump and drift 0/26** (only gross jumps are visible without wheels/IMU) |
| [comma2k19](https://github.com/commaai/comma2k19) | clean highway with CAN wheel speeds + IMU | two full chunks (about 6.7 vehicle-hours): about **9 to 10 false `sensor_fault` episodes per vehicle-hour** (chunk 1: 10.07, chunk 3: 9.12), almost all dead-reckoning heading drift |

### Simulated fleet
All numbers come from the scripts named; logs are in `reports/`.

- **Evaluation** (`tools/eval_detector.py`, seeds 7 and 11, about 54 injected events each): 100% detected, 0 false alerts of any label.
- **Clean fleet** (`tools/clean_stress.py` 192 h + `tools/clean_long.py` 144 h, everything switched on): 0 false attack labels, 0 false repair tickets; 4 false `sensor_fault` episodes in 336 vehicle-hours, all `dr_residual` in urban multipath.
- **Red team** (`tools/redteam_full.py`, 59 scenarios × 12 attacked cars, 7-minute attacks, 36 clean cars watched in every run; table in `reports/redteam_full.txt`). False flags on clean cars: **0 of 2,124.**

| Group | Scenarios | Caught | Notes |
|---|---|---|---|
| Fast GPS spoofing (jump, drift, freeze, clock, replay, strong-signal spoofer, jamming, regional) | 8 | 100% | 3–11 s |
| Stealth GPS (road-following, sideways, hops, 0.3–1.0 m/s; with multipath, outage, detector restart) | 8 | 94/96 | 54–144 s; worst miss 756 m (periodic hops, 1 car) |
| GPS field forgery (speed, heading, altitude) | 3 | 100% | flagged as sensor fault |
| Drift hidden behind a fake "urban canyon" | 1 | 10/12 | 272 s |
| Satellite count forged | 1 | **0/12** | not evidence alone: multi-GNSS receivers legitimately see 20–40 satellites |
| Wheel / odometer / IMU / RPM / ignition forged at the source (valid signatures) | 19 | 227/228 | flagged as broken sensor, never as attack |
| Fuel forged at the source | 5 | 43/60 | slow rise 7/12 in 7 min; **fuel replay (60 s old values) undetectable: 0/12** |
| Tyre pressure forged at the source | 5 | 100% | 2–107 s |
| Cell data forged | 3 | 100% | 3–73 s |
| Readings changed after signing | 3 | 100% | 1 s, attack label |
| GPS + wheels + odometer + gyro faked together | 2 | 100% | 65 s; 8/12 reach the attack label |
| Everything faked including cells (telematics unit owned) | 1 | 12/12 flagged, **1/12 as attack** | the limit, see below |

### Robustness tests (failures, restarts, bad input)
`tools/acceptance.py`, `tools/restart_test.py`; logs in `reports/logs/`.

| Failure | Test | Result |
|---|---|---|
| Garbage input | T1: 3,000 fuzzed messages, 100k nested brackets | 0 crashes, 0 internal errors |
| Network outage, then a burst of buffered messages | T2: 10 s, 60 s, 600 s outages, 2 seeds | 0 false alerts in all 6 runs |
| Detector starts 60 s behind (consumer backlog) | T2b | catches up with 0 false alerts |
| Clock attack timed around an outage | T6: before, during, after the outage | caught every time; no other car flagged |
| Broker outage / broker rejects outputs | T7: delivery gate, tested against a **fake broker** (repeat on real Kafka by hand) | no input acknowledged before its outputs were delivered; a rejected batch is left uncommitted and re-read |
| Device or simulator restart | `restart_test.py`, 3 seeds; T8 | 24 resets, 0 false alerts; a restart while under suspicion is flagged as a suspicious reset |
| Detector restart during a stealth attack | red team (one of the 59 scenarios) | covered |

Other checks: trip audit on slow drift (`tools/audit_drift_test.py`: 12 cars, 0.3–1.0 m/s, 25 min: audits turn
"evidence"/"far" on all 12; 8/12 reach `audit_confirmed`; 0 clean cars alerted). Performance (`tools/bench.py`, one
core, no broker): about 3,000–3,300 messages/s at 24 to 1,000 cars; one core keeps up with about 3,000 cars sending
1 message/s; beyond that, partition by vehicle and run more detectors. The `tests/` folder holds security and
correlator regression tests (the tests about the console PIN are out of date, because the PIN was removed before
submission).

---

## Limits (read this)

**The biggest ones**
- **False alarms on real driving.** On comma2k19 the dead-reckoning check raises about 9 to 10 false `sensor_fault` alerts per vehicle-hour, almost all from heading drift on real roads, which our simulator does not reproduce. The wheel-based physics checks are measured on real driving only at small scale and need tuning. Next step: a heading-drift correction, validated on held-out real chunks.
- **Tuned on the same recordings.** The real-data thresholds were tuned on the recordings they are measured on. It is a first calibration, not a held-out result.
- **The live demo is simulated.** Our simulator generates both the attacks and the normal noise.
- **A compromised telematics unit is the limit.** If an attacker owns the unit that holds the keys, every reading, signature and challenge answer can be forged consistently ("coordinated_full": flagged on 12/12 cars, but as an attack on only 1/12). Only outside evidence helps then: other cars (correlator) or roadside/network measurements. In real cars the keys must live in secure hardware (HSM/SHE); here one shared `SENSOR_KEY_SECRET` stands in for that.

**Where real data is coarse**
- Network position is km-accurate at best (Bleik: 1.3 km median error, 36 km outliers), so it only catches gross jumps.
- AGC and constellation checks need a receiver that reports them; phones without AGC were labelled "sensor fault" more often.
- Trip audits see offsets of roughly 300–600 m, not tens of metres.

**Simulation choices that help detection (disclosed)**
- Cell towers and radio are synthetic: tower positions generated along the routes (real data: OpenCelliD), each with its own power (−6 to +6 dB) and circular range; signal = path loss + 3 dB shadow fading + 1 dB noise; LTE A3/A2 handover rules. The detector knows the same model. Real cities shadow by 6–8 dB, so the cell checks would need per-tower calibration from real traffic.
- Stationary Doppler speed noise 0.05 m/s; satellite count changes about every 25 s; 40% of cars OSNMA-capable (an assumption).
- The stopped-car test targets about 1 false trigger per 10,000 stops (a design target, not measured). At fleet scale it should need a second signal before alerting.
- Checks pause for at most 180 s per 5 min of signal-confirmed multipath. An attacker who fakes realistic multipath gets that window.

**Security of this demo**
- Condense's Kafka endpoint is SASL_PLAINTEXT, so locations cross the wire unencrypted. `KAFKA_CA_FILE` + `SASL_SSL` is supported for brokers that offer TLS. Compensating controls: SCRAM auth, team-prefixed topics, per-sensor MACs with freshness counters, signed challenge answers, vehicle-id limits, 64 KB message cap. Telemetry positions are not signed (GPS is the thing being judged).
- The dashboard is public for the hackathon (simulated cars only). Before real vehicles: set `VIEW_TOKEN`, keep `TRUST_PROXY=1` only behind a proxy that adds `X-Forwarded-For`, and put real SSO in front.
- State is in memory. A detector restart re-learns each car (60 s warm-up).

---

## Run it yourself

```powershell
python -m venv .venv; .venv\Scripts\Activate.ps1
pip install -r requirements.txt

# tests (no Kafka needed)
python tools\acceptance.py --world data\world
python -m pytest -q tests
python tools\redteam_full.py --jobs 2                           # 59 attack scenarios, ~8-15 min
python tools\clean_long.py --seed 11 --minutes 90
python tools\bench.py

# real data: see reports\ROUND5_REALDATA_REPORT.md section 7 for every dataset
pip install -r requirements-tools.txt
python tools\realdata\oligeri.py --data ..\olig\x --out data\real\oligeri.jsonl
python tools\replay_real.py data\real\oligeri.jsonl --mode inject --trials 26

# the pipeline against Condense Kafka: put KAFKA_* and topic names in .env (never commit it)
python simulator\shadowcheck_sim.py --world data\world          # type: attack V07 jump
python transforms\detector\main.py
cd dashboard; uvicorn bridge:app --port 8080
```

## Deploy on Condense

1. Kafka panel: create topics (prefix `team-sentinel_`): `shadowcheck-telemetry`, `shadowcheck-alerts`, `shadowcheck-challenges`, `shadowcheck-control`.
2. Applications: create from this GitHub repo and publish (simulator: Input Connector; detector: Transform; dashboard: Output with **Expose HTTP(s)** on port 8080).
3. Deploy each with its ENV file from `deploy/` (`shadowcheck_<app>_envs.json`). Enter the Kafka password and `SENSOR_KEY_SECRET` (same value for simulator and detector) in Condense only, as Password variables. The detector's file sets `RUN_CORRELATOR=true`, so three apps are enough.
4. Open the dashboard URL + `health`: `source` should say `connected`, `vehicles` 24.

## Message types (alerts topic)

`vehicle_state` (every fix: position, trust, health, OSNMA, challenge state) · `alert` (opens, repeats every 15 s, clears) · `device_reset` · `challenge_result` · `incident` · `label_upgrade` · `fleet_evidence` · `incident_report` · `maintenance_ticket` · `trip_audit` · `ground_truth` (planned-trip car only; demo only, never used by the detector). Optional topics: `trusted_location` (position + trust for other apps), `quarantine` (raw telemetry from suspect cars).

## Glossary

**Spoofing**: sending fake GPS signals so a receiver reports a false position. **Jamming**: drowning GPS signals so the receiver loses its fix. **C/N0**: satellite signal strength. **AGC**: the receiver's automatic gain, which drops under jamming. **HDOP**: a measure of how good the satellite geometry is. **IMU**: gyro and accelerometer. **Dead reckoning**: working out position from wheel distance and heading. **OSNMA**: Galileo's signal authentication. **HMAC**: a keyed signature that detects changed data.

## Credits and licences

- Map data © OpenStreetMap contributors (ODbL). Routes: OSRM. Elevation: Copernicus DEM via Open-Meteo. Map tiles © OpenStreetMap contributors.
- Map library: Leaflet 1.9.4 (BSD-2-Clause). QR codes: qrcode-generator (MIT). Both bundled in `dashboard/static/vendor/`. Fonts: Fraunces and IBM Plex (SIL OFL).
- Ideas we build on: Oligeri et al. 2022 (cellular data to detect GPS spoofing on cars); Crowd-GPS-Sec (IEEE S&P 2018) and Tippenhauer et al. (one spoofer, many receivers); Narain et al. 2019 (road-following attacks on GPS + IMU); Galileo OSNMA; ESA AutoTrust (closest prior work).
- Real data: VAARA, University of Vaasa (Yliaho et al., IEEE/ION PLANS 2025), recorded at Jammertest 2024 run by the Norwegian authorities; comma2k19 by comma.ai (MIT); Oligeri, Sciancalepore, Ibrahim, Di Pietro (HBKU), data GPL-3.0. Only our converted results are in this repo, never the datasets.
- Python dependencies (all permissive): FastAPI, Starlette, Pydantic, uvicorn (MIT/BSD); confluent-kafka (Apache-2.0); nats-py (Apache-2.0); PyYAML, python-dotenv (MIT/BSD); numpy for the offline tools (BSD).
- **AI disclosure:** this project was built with substantial help from an AI assistant (Anthropic's Claude) for code, tests and review. The team designed, directed, tested and is responsible for it.
