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

> Most figures here are measured on **simulated data** (our fleet simulator on real Pune roads).
> [Results on real data](#results-on-real-data-round-5) covers the public real recordings, including real
> over-the-air jamming and spoofing from Jammertest 2024. See [Limits](#limits-read-this).

---

## The pipeline on Condense

```
 attack console (phone) ──►      control topic ──┐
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
| Cell signal | serving-cell signal strength vs GPS distance to that tower (60 s mean) | forged cell data, far-away fakes |
| Physics of the readings | odometer never runs backwards; tyre pressure can't jump 3 psi in a second; fuel can't rise while driving; altitude 150 m off the terrain | forged or broken sensors |
| **AGC** (Round 5) | receiver gain vs the car's own level (L1 minus L5 when both are reported) | jamming, high-power spoofers |
| **Constellations** (Round 5) | GPS / Galileo / GLONASS / BeiDou: which ones still contribute to the fix; per-constellation or second-receiver positions | band-selective jamming/spoofing (Jammertest: GPS + Galileo gone, BeiDou kept the fix) |
| **Network position** (Round 5) | GPS vs cell/Wi-Fi position (Android NLP, modem, cell database) | gross jumps (5 km or more) |

Map, terrain and OSNMA only ever **add** evidence; they never alert alone and never switch a check off.

**Fleet sensor profile:** `ABSENT_SENSORS` (detector ENV) lists sensors the fleet's vehicles do not have, e.g.
`wheel,odo,rpm,fuel,tyres,cell,hdop` for a phone-based fleet. Their checks are skipped. The list is server-side
only: a message that leaves sensors out without the profile still fails validation, so an attacker cannot
switch checks off by omitting fields.

**Signed sensors** (`sensors.py`, SecOC-style): wheel speed, odometer, RPM, fuel and tyres each carry an
HMAC over the value and a freshness counter (`SENSOR_KEY_SECRET`, shared by the simulator and the
detector). A reading changed after signing, or an old message replayed, is caught at once
(`sensor_tampered`). Counters survive restarts, so a replay can't pass itself off as a reboot.
A valid signature only proves the reading left the sensor unchanged, not that the sensor told the truth.

**Maintenance** (`maintenance.py`): broken wheel-speed, odometer, gyro, accelerometer, tyre, fuel and RPM
sensors are recognised within seconds (frozen values, a sensor disagreeing with the others), get a
repair ticket (component, severity, action, evidence), and are **left out of the security checks**
until they're fixed, so a broken part can't make a fake attack.

**Trip audit** (`audit.py`): for a car's recent trip, tower A → B → C → D, every segment is checked
from independent sources: odometer, wheel distance, the fleet's learned road length, GPS track length,
arrival time, fuel used, tyre heat and RPM, plus *where* the car handed over between towers (compared
with where other cars hand over for the same tower pair) and a three-tower position from signal
strengths. Each check is "agrees", "evidence" or "far"; the diagnosis says who disagrees with whom
(GPS against everything else = spoofing; one vehicle sensor against the rest = sensor fault). An audit
never alerts on its own: a "far" GPS finding becomes an attack only when two cell challenges in a row
back it up. Audits run at random, on suspicion, or on demand, and form a hash-chained log. Handover
spots are learned from trusted traffic (an attacked car's points are purged); a starter map is learned
offline from clean simulated driving (`tools/learn_handover_map.py`).

**Challenge-response** (`challenge.py`): when something looks wrong, and also at random so an attacker
can't tell when they're being checked, the server asks the car for readings it doesn't normally send
(neighbour cells with signal strength, odometer, wheel speed, an IMU burst). The answer comes over the
cellular channel, which a GNSS spoofer doesn't control; neighbour-cell signal strengths are converted
to distances and compared with where the GPS says the car is. A failed challenge upgrades a
"maintenance" alert to an attack. Cost controls: fleet-wide budget per minute, a reserve random checks
can't use, one open challenge per car, minimum gap and cap per car, escalation on inconclusive answers,
one retry on timeout. The request is identical whatever triggered it.
Round 4: **every requested reading is checked**, not only the cells. Wheel speed, odometer, fuel, tyres
and the IMU burst must match the car's latest telemetry, because the answer travels on a separate path
and a telemetry stream altered in transit disagrees with it. Answers are **signed** (HMAC over the
challenge id, which is a single-use nonce, and the data); unsigned or altered answers are rejected as
forged and don't use up the real car's challenge. An answer from the wrong car is ignored without
consuming that challenge. NaN, infinite or absurd values are ignored. Signal strengths are judged with a
chi-square test over all cells (3 dB shadow fading). A failure only counts once a second challenge
about 15 s later fails too (one deep fade can fool one answer, not two).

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

Open the dashboard, scan the QR code (or open `/console`). No PIN. Everything is cleared automatically 3 minutes after the last attack (`AUTO_RESET_S`):

| Button | What you'll see |
|---|---|
| Jump / Drift / Freeze / Clock | the car turns red in Security with plain reasons and "caught N s after launch" |
| Stealth: slide / push sideways | slower on purpose; the car gets challenged; it may start in Maintenance and get upgraded |
| Spoof every car near it | one **regional incident** on the map: zone, estimated transmitter area, witnesses |
| Jam every car near it | one **suspected jamming** incident instead of several "broken GPS" jobs |
| **Same symptom, two causes** | two cars freeze at the same moment: the broken receiver goes to Maintenance, the spoofed one to Security |
| GPS antenna / receiver / tyre / fuel / wheel / odometer / gyro / RPM | Maintenance with a repair ticket, never Security |
| **Plan a trip** (route, start, end, spoof point, attack) | car V25 drives it; the dashboard draws the simulator's true track as a dashed black line, labelled (the detector never sees it) |
| **Attack the car's own sensors** | forged at the source (valid signatures): caught by physics or flagged as a broken sensor; "after signing" is caught in 1 s |
| Audit this car now | a trip audit card in the car's detail panel, with handover spots and three-tower fixes on the map |

Console safety: allow-listed commands only; rate-limited (12 per minute per client); automatic `clear all` after
`AUTO_RESET_S` seconds (default 180) with no new attack; the console only says "delivered" once the broker has
confirmed the command. There is no PIN, so turn the console off (stop the dashboard app) after judging.

---

## Results (simulated data)

All numbers below were produced by the scripts named, on simulated data; logs are in `reports/`.

**Evaluation** (`tools/eval_detector.py`, seeds 7 and 11, ~54 injected events each: attacks, regional,
freeze, clock, receiver faults, tyre and fuel leaks, bad data): **100% detected, 0 false alerts of any label (simulated fleet).**

**Clean fleet, complete detector** (`tools/clean_stress.py` 192 vehicle-hours, plus `tools/clean_long.py`
144 vehicle-hours with signatures, challenges, trip audits and maintenance all on, simulated fleet): **0 false attack
labels, 0 false repair tickets**; 4 false `sensor_fault` episodes in 336 vehicle-hours, all `dr_residual`
in urban multipath.

**Red team** (`tools/redteam_full.py`, 59 scenarios × 12 attacked cars, 7-minute attacks, 36 clean cars
watched in every run; full table in `reports/redteam_full.txt`). False flags on clean cars: **0 of 2,124.**

| Group | Scenarios | Caught (all cars) | Notes |
|---|---|---|---|
| Fast GPS spoofing (jump, drift, freeze, clock, replay, strong-signal spoofer, jamming, regional) | 8 | 100% | 3–11 s; regional spoof and jamming each become one incident |
| Stealth GPS (road-following, sideways, hops, 0.3–1.0 m/s; with multipath, outage, detector restart) | 8 | 94/96 | 54–144 s; worst miss 129 m (road-following 0.3 m/s), 756 m (periodic hops, 1 car) |
| GPS field forgery (speed, heading, altitude) | 3 | 100% | flagged as sensor fault (the receiver output is inconsistent) |
| Drift hidden behind a fake "urban canyon" | 1 | 10/12 | 272 s; worst miss 212 m |
| Satellite count forged | 1 | **0/12** | not evidence on its own: multi-GNSS receivers legitimately see 20-40 satellites |
| Wheel / odometer / IMU / RPM / ignition forged at the source (valid signatures) | 19 | 227/228 | flagged as a broken sensor, never as an attack |
| Fuel forged at the source | 5 | 43/60 | +8 L step in 1 s; slow rise 7/12 in 7 min (10/12 in 15 min); fuel replay (60 s old values) is undetectable: 0/12 |
| Tyre pressure forged at the source | 5 | 100% | 2–107 s |
| Cell data forged (serving cell, +15 dB signal, replayed reports) | 3 | 100% | 3–73 s |
| Readings changed after signing | 3 | 100% | 1 s, attack label |
| GPS + wheels + odometer + gyro faked together | 2 | 100% | 65 s; 8/12 reach the attack label |
| Everything faked including cells (telematics unit owned) | 1 | 12/12 flagged, **1/12 as attack** | the limit: see below |

**Trip audit on slow drift** (`tools/audit_drift_test.py`, 12 cars at 0.3–1.0 m/s for 25 min): audits
turn "evidence"/"far" on all 12 as the offset grows past ~300–600 m; 8/12 reach `audit_confirmed`
(audit far + two failed cell challenges); 0 clean cars alerted.

**Performance** (`tools/bench.py`, one CPU core, no broker, full detector incl. JSON in/out):
~3,000–3,300 messages/s at 24, 100, 500 and 1,000 cars; per-message latency p50 0.3 ms, p95 0.45 ms,
p99 0.5–0.6 ms, max 12 ms; 0 errors. One core keeps up with about 3,000 cars sending 1 message/s;
beyond that, partition by vehicle and run more detector instances.

**Tests**: `tools/acceptance.py` (fuzzing, outages, backlog, clock attacks, delivery gate, forged restart,
HDOP evasion, correlator, challenge loop, two causes, fuel leak, console allow-list, restart, evaluation):
all pass. `tests/` (39 tests: security regressions and correlator): all pass.

---

## Results on real data (Round 5)

Full report with all links, methods and tuning notes: [`reports/ROUND5_REALDATA_REPORT.md`](reports/ROUND5_REALDATA_REPORT.md).
Adapters live in `tools/realdata/`, the replay script is `tools/replay_real.py`, and results are in `reports/realdata/`.

| Dataset | What | Result |
|---|---|---|
| [VAARA](https://github.com/UniVaasaDigiEco/VAARA) (Jammertest 2024, Norway) | **real over-the-air** jamming and spoofing; 7 phone recordings, 13.2 h outside test windows | jamming windows **4/5** detected (all as attack); spoofing windows **10/12** (6 as attack, 4 as sensor fault). Round 4 checks alone: 0/5 and 6/12. 7 security alerts outside logged windows (3 within 8 min of a window) |
| [Oligeri et al.](https://github.com/cri-lab-hbku/gps-spoofing-detection-cellular) (Doha) | clean driving, GPS + cells only, 5.5 h | **0 false alarms**; injected 50 km jump 15/26; **1 km jump and drift 0/26** (no wheels/IMU/signal data: only gross jumps are visible) |
| [comma2k19](https://github.com/commaai/comma2k19) | clean highway with CAN wheel speeds + IMU | 1-min sample: 0 alerts. Two full chunks (about 6.7 vehicle-hours, replayed with real wheel speeds and IMU): about **9 to 10 false `sensor_fault` episodes per vehicle-hour**, almost all dead-reckoning heading drift. See Limits |

The real-data thresholds were tuned on these same recordings (documented in the report). Treat them as a first
calibration, not a held-out result.

## Limits (read this)

- **Mostly simulated data.** Our simulator generates both the attacks and the normal noise. The real-data runs
  (Round 5) cover phones without wheels (VAARA, Oligeri) and two comma2k19 chunks (about 6.7 vehicle-hours with wheels and IMU). On those
  chunks the wheel-based dead-reckoning check false-alarms about 9 to 10 times per vehicle-hour (see below), so the physics checks
  that need wheels are **only measured on real driving at small scale, and need tuning**.
- **Real-data methods are coarse where the data is coarse.** The network position is km-accurate at best (Bleik:
  1.3 km median error, 36 km outliers), so it only catches gross jumps. AGC and constellation checks need a
  receiver that reports them; phones without AGC were labelled "sensor fault" more often.
- **Synthetic cell towers and radio.** Tower positions are generated along the routes (real data:
  OpenCelliD). Each tower has its own power (-6 to +6 dB) and a circular range; received signal = path
  loss + 3 dB shadow fading (10 s correlation) + 1 dB noise; handover follows LTE A3 (3 dB hysteresis,
  2 s time-to-trigger) and A2 (below -105 dBm). The detector knows the same model. Real cities shadow by
  6–8 dB with buildings in the way, so the cell checks (challenge, trilateration, cell-signal check)
  would need per-tower calibration from real traffic and would resolve less.
- **Trip audit resolution.** Cell handovers and three-tower fixes are coarse: the audit sees offsets of
  roughly 300–600 m, not tens of metres. The starter handover map is learned from simulated driving.
- **Simulator choices that help detection** (disclosed): stationary Doppler speed noise 0.05 m/s (a
  receiver-datasheet figure; real receivers need "static hold" configured); satellite count changes
  about every 25 s; 40% of cars OSNMA-capable (an assumption about receiver adoption).
- **Stop checks at fleet scale.** The stopped-car test targets ~1 false trigger per 10,000 stops, a
  design target, not measured. At 10,000 cars that's dozens of triggers per hour; in production it
  should need a second signal before alerting.
- **Degraded-signal budget.** Checks pause for at most 180 s per 5 min of signal-confirmed multipath.
  An attacker who fakes realistic multipath (low, noisy C/N0 *and* high HDOP) gets that window.
- **Transport and identity.** Condense's Kafka endpoint is SASL_PLAINTEXT, so locations cross the wire
  unencrypted. `KAFKA_CA_FILE` + `SASL_SSL` is supported for brokers that offer TLS. Compensating controls
  here: SCRAM auth, team-prefixed topics, per-sensor MACs with freshness counters, signed challenge
  answers, vehicle-id pattern and table limits, 64 KB message cap. Telemetry *positions* are not signed
  (GPS is the thing being judged); someone who can write to the telemetry topic can still invent
  messages for a car, but not valid sensor signatures without the key.
- **A compromised telematics unit is the limit.** If the attacker owns the unit that holds the keys,
  every reading, signature and challenge answer can be forged consistently ("coordinated_full" in the
  red team: flagged on 12/12 cars, but as an attack on only 1/12). Only outside evidence can help then:
  other cars (correlator), roadside or network-side measurements. In real cars the keys must live in
  secure hardware (HSM / SHE); here one shared `SENSOR_KEY_SECRET` stands in for that.
- **Measured false positives (simulated fleet).** 0 false attack labels in 336 clean vehicle-hours, but 4 false
  maintenance alerts (dead-reckoning residual in urban multipath): about 1 per 84 vehicle-hours.
- **Measured false positives (real driving).** On two comma2k19 chunks (about 6.7 vehicle-hours) the detector raises
  about 9 to 10 false `sensor_fault` episodes per vehicle-hour (chunk 1: 10.07, chunk 3: 9.12), almost all from the
  dead-reckoning residual check (heading drift on real roads, which the simulator does not reproduce). Next step: a
  heading-drift correction, validated on held-out real chunks. Reports: `reports/realdata/`.
- **Dashboard access.** For the hackathon the dashboard is public (simulated cars only). Before real
  vehicles: set `VIEW_TOKEN` (page and WebSocket refuse viewers without it), keep `TRUST_PROXY=1` only
  behind a proxy that appends `X-Forwarded-For`, and put real SSO in front; a shared token is not
  per-user authorisation. The WebSocket accepts same-host origins only, at most `MAX_WS_CLIENTS` viewers;
  pages are served with CSP / no-frame headers and map tooltips render text only.
- **State is in memory.** A detector restart re-learns each car (60 s warm-up).

---

## Run it locally (Windows PowerShell)

```powershell
python -m venv .venv; .venv\Scripts\Activate.ps1
pip install -r requirements.txt

# tests (no Kafka needed)
python tools\acceptance.py --world data\world
python -m pytest -q tests                                       # security + correlator regressions
python tools\redteam_full.py --jobs 2                           # 59 attack scenarios, ~8-15 min
python tools\clean_long.py --seed 11 --minutes 90               # clean fleet, complete detector
python tools\bench.py                                           # throughput / latency
python tools\ui_smoke.py                                        # end-to-end page check (needs playwright)
python tools\learn_handover_map.py --minutes 60                 # rebuild data\world\handover_map.json

# real data (Round 5): see reports\ROUND5_REALDATA_REPORT.md section 7 for every dataset
pip install -r requirements-tools.txt
python tools\realdata\oligeri.py --data ..\olig\x --out data\real\oligeri.jsonl
python tools\replay_real.py data\real\oligeri.jsonl --mode inject --trials 26

# the pipeline against Condense Kafka: put KAFKA_* and topic names in .env (never commit it)
python simulator\shadowcheck_sim.py --world data\world          # type: attack V07 jump
python transforms\detector\main.py
python transforms\correlator\main.py
cd dashboard; uvicorn bridge:app --port 8080
```

## Deploy on Condense

1. Kafka panel → create topics (prefix `team-sentinel_`): `shadowcheck-telemetry`, `shadowcheck-alerts`,
   `shadowcheck-challenges`, `shadowcheck-control`.
2. Applications → create from this GitHub repo → publish (simulator: Input Connector; detector and
   correlator: Transform; dashboard: with **Expose HTTP(s)** on port 8080).
3. Deploy each with its ENV file from `deploy/` (`shadowcheck_<app>_envs.json`), entering the Kafka
   password and `SENSOR_KEY_SECRET` (same value for simulator and detector) in
   Condense only, as Password-type variables. The detector's file sets `RUN_CORRELATOR=true`, so three apps
   are enough (simulator, detector, dashboard). Set it to `false` only if you deploy the correlator as a 4th app. Optional: `VIEW_TOKEN` on the dashboard to require
   `?token=...` for viewers.
4. Open the dashboard URL + `/health`: `source` should say `connected`, `vehicles` 24.

## Message types (alerts topic)

`vehicle_state` (every fix: position, trust, health, OSNMA, challenge state) · `alert` (label opens,
repeats every 15 s, clears) · `device_reset` · `challenge_result` · `incident` · `label_upgrade` ·
`fleet_evidence` · `incident_report` · `maintenance_ticket` (open / resolved, component, severity,
action, excluded sensors) · `trip_audit` (per-segment and window checks, bands, diagnosis, hash chain)
· `ground_truth` (planned-trip car only, demo: the simulator's true position, never used by the detector). Optional topics: `trusted_location` (position + trust for other
apps), `quarantine` (raw telemetry from suspect cars).

## Credits and licences

- Map data © OpenStreetMap contributors (ODbL). Routes: OSRM. Elevation: Copernicus DEM via Open-Meteo.
- Map tiles © OpenStreetMap contributors. Map library: Leaflet 1.9.4 (BSD-2-Clause). QR codes: qrcode-generator (MIT).
  Both bundled in `dashboard/static/vendor/`.
- Ideas we build on: Oligeri et al. 2022 (cellular data to detect GPS spoofing on cars);
  Crowd-GPS-Sec (IEEE S&P 2018) and Tippenhauer et al. (one spoofer, many receivers); Narain et al.
  2019 (road-following attacks on GPS + IMU, the same loophole our red team found); Galileo OSNMA
  (operational since July 2025); ESA AutoTrust (closest prior work).
- Real data (Round 5): VAARA, University of Vaasa (Yliaho et al., IEEE/ION PLANS 2025), recorded at Jammertest
  2024 run by the Norwegian authorities; comma2k19 by comma.ai (MIT); Oligeri, Sciancalepore, Ibrahim, Di Pietro
  (HBKU), data GPL-3.0. Only our converted results are in this repo, never the datasets.
- Python dependencies (all permissive): FastAPI, Starlette, Pydantic, uvicorn (MIT/BSD); confluent-kafka
  (Apache-2.0); nats-py (Apache-2.0); PyYAML, python-dotenv (MIT/BSD); numpy for the offline tools (BSD).
- **AI disclosure:** this project was built with substantial help from an AI assistant (Anthropic's
  Claude) for code, tests and review. The team designed, directed, tested and is responsible for it.
