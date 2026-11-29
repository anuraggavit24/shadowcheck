# ShadowCheck Round 4: engineering, red-team and readiness report

Everything here was measured in this session on **simulated data** (our simulator, real Pune roads,
synthetic towers). Logs and raw tables are in `reports/` and `reports/logs/`. Nothing was run against a
real vehicle, a real radio, or the real Condense broker.

---

## A. What changed (files)

| Area | Files |
|---|---|
| Detector | `transforms/detector/detector.py`, `challenge.py`, `main.py`, `transport.py`, `world.py`; new `audit.py`, `maintenance.py`, `radio.py`, `sensors.py` |
| Correlator | `transforms/correlator/correlator.py`, `main.py` |
| Simulator | `simulator/shadowcheck_sim.py` (radio model, signed sensors, 41 sensor/telemetry attack kinds, planned trips, signed challenge answers) |
| Dashboard | `dashboard/bridge.py`, `static/index.html`, `static/console.html` |
| Deployment | `Dockerfile`, `docker/start.sh`, `deploy/*_envs.json`, `.env.example` (x2), new root `.gitignore` |
| Data | `data/world/handover_map.json` (learned offline), `transforms/detector/towers.csv` (synced with `data/world`) |
| Tests / tools | new `tests/test_security.py` (33), `tests/test_correlator.py` (6), `tools/redteam_full.py`, `tools/clean_long.py`, `tools/bench.py`, `tools/ui_smoke.py`, `tools/audit_drift_test.py`, `tools/learn_handover_map.py` |

Packaging check: `requirements.txt`, `world.py`, `data/world/*`, Leaflet and QR assets, offline wheels and
the documented test scripts were all present. The real packaging defect was issue 1 below.

---

## B. Engineering report: issues found and fixed

Severity: **C** critical, **H** high, **M** medium, **L** low. "Verified" names the test that fails on the old
code and passes now.

| # | Sev | Issue (root cause) | Where | Fix | Verified |
|---|---|---|---|---|---|
| 1 | C | In Docker the detector and correlator read an empty `world/` folder and a stale `towers.csv` whose tower positions differed from the simulator's: no roads, no terrain, wrong towers in production | `detector/main.py`, `correlator/main.py` | `world.find_world_dir()` (WORLD_DIR → component `world/` → `data/world`); `ENV WORLD_DIR` in Dockerfile; tower file synced | image-layout start-up log: `towers=61 … roads=40449 segments, terrain=yes` |
| 2 | C | An odometer running backwards was treated as a device reboot, which **wiped the car's history**: rolling the odometer back was an evasion | `Detector._reset_reason` | rollback flagged as `odometer_rollback` (fault + ticket), odometer excluded 5 min, no reset | `test_odometer_rollback…`; red team 0/12 → 12/12 |
| 3 | H | A challenge answer from the wrong car **consumed the real car's pending challenge** (record popped before the vehicle check) | `ChallengeManager.on_response` | vehicle checked before consuming | `test_wrong_vehicle_response…` |
| 4 | H | Replaying an old signed message with an old `seq` looked like a reboot; the reset also reset the signature freshness counter, so the **replay was accepted** | `Detector._reset` | freshness counter carried across resets | `test_replayed_signed_telemetry…` |
| 5 | H | Console PIN compared only the first 64 bytes | `bridge.command` | full-length SHA-256 digests, constant time, 128-char cap | `test_pin_truncation_bypass…` |
| 6 | H | PIN lockout bypass: uvicorn's proxy-header handling rewrote the client address from `X-Forwarded-For` for local connections, and the bridge trusted that header unconditionally | `start.sh`, `Console.client` | `--no-proxy-headers`; header trusted only with `TRUST_PROXY=1` | `test_wrong_pin_lockout…forwarded_for` |
| 7 | H | WebSocket: no origin check, no limit → any website could read fleet positions through a visitor's browser; unbounded connections | `bridge.ws` | same-host origin (or `ALLOWED_ORIGINS`), `MAX_WS_CLIENTS`, optional `VIEW_TOKEN` for page + socket | `test_websocket_rejects_foreign_origin`, `test_viewer_token_enforced` |
| 8 | H | Stored XSS: Leaflet renders tooltip strings as HTML; incident type / ids from the topic went into tooltips | `index.html` | `tip()` text-only element for every tooltip; ids must match `[A-Za-z0-9_.:-]{1,32}` | `test_malicious_ids_and_types…` |
| 9 | H | Detector memory: any `vehicle_id` string of any length created state; `msg_id` of any length stored in the de-dup table | `Detector._process` | id pattern (`VEHICLE_ID_PATTERN`), `DETECTOR_MAX_VEHICLES` with idle eviction, long msg_ids hashed | `test_oversized…`, `test_arbitrary_vehicle_creation_is_capped` |
| 10 | H | Challenge asked for wheel speed, odometer, fuel, tyres and an IMU burst but **only judged the cells** | `challenge.py` | `check_readings()` compares every requested reading with the latest telemetry | `test_challenge_readings_are_checked…` |
| 11 | H | Challenge answers unauthenticated | `challenge.py`, simulator | HMAC over challenge id (single-use nonce) + canonical data; forged answers rejected and do not consume the challenge | `test_forged_challenge_response…` |
| 12 | M | One unlucky challenge (three cells in a deep fade) produced an attack label: measured ~1 false failure per 1,000 clean answers | `challenge.py` | chi-square judge + **two-strike rule** (second challenge 15 s later must fail too), also for audit confirmations | clean runs: 0 false failures in 144 vehicle-h |
| 13 | M | NaN / inf / absurd RSSI in answers | `ChallengeManager.judge` | finite and −140…−20 dBm or ignored | `test_malformed_rssi…` (8 values) |
| 14 | M | `fuel_l` (1e308 accepted), `ignition`, accelerometer, cell RSSI and neighbour list not validated | `validate()` | ranges added | `test_nan_and_infinite…` |
| 15 | M | Console said "ok" and the dashboard counted "caught in N s" even when a command was **not delivered** | `bridge.command` | `accepted` vs `published`; only delivered commands start the clock | `test_pin_truncation…` (demo → 503, `published:false`) |
| 16 | M | One-tyre +6 psi jump while driving accepted as a "refill" (evasion) | `_check_tyres` | refills only while stopped; >3 psi jump in 1 s while moving = `tyre_reading_jump` | red team 0/12 → 12/12 |
| 17 | M | Forged altitude (+250 m) never alerted (terrain is map-only evidence) | `_check` | `altitude_impossible` (>150 m with a good fix, 10 fixes) | 0/12 → 12/12 |
| 18 | M | Forged accelerometer undetected | `maintenance.py` | accel vs d(wheel speed)/dt, 30-sample window | 0/12 → 12/12 |
| 19 | M | Forged cell signal strength undetected | `_check` | serving-cell RSSI vs GPS distance, 60 s mean, 10 dB | 0/12 → 12/12, 0 clean FP in 144 vehicle-h |
| 20 | M | Fuel jumping up while driving took 209 s (10/12) | `_check_fuel` | `fuel_reading_rise` (>2 L above the lowest level since the last ≥60 s stop) | 12/12 in 1 s |
| 21 | M | Trip audit false positives: GPS track length inflated by fix noise, MAD spread too small, one tower pair crossed on several roads, trilateration diverging to 1,000 km on collinear towers | `audit.py`, `radio.py` | 5 s decimated track; window totals; k-nearest-neighbour handover score scaled by the fleet's p95; damped LSQ with trust region and range sanity check | clean: 23 false "inconsistent" per half hour → 0 alerts in 144 vehicle-h |
| 22 | M | Maintenance: dropped / rejected messages made a healthy odometer look broken (12 false faults in eval) | `maintenance.py` | wheel distance integrated by sequence number, window reset on gaps | eval false 12 → 0 |
| 23 | M | Learned handover map was purged by live incidents (timestamps collided) | `TripAuditor.load` | loaded points tagged `map:` at t=0 | drift test 11/12 confirmed |
| 24 | M | Correlator: unbounded car table; jamming declared from coincident dropouts even with healthy cars inside the area | `correlator.py` | `CORRELATOR_MAX_CARS`; witness veto | `test_correlator_car_table_is_bounded`, `test_two_unrelated_dropouts…` |
| 25 | L | Bridge state unbounded (vehicles, alerts, upgrades); a stalled viewer blocked broadcasts | `bridge.Hub` | caps + 2 s send timeout | `test_dashboard_state_is_bounded` |
| 26 | L | No security headers | `bridge` | CSP, `X-Frame-Options: DENY`, `nosniff`, `no-referrer` | header dump |
| 27 | L | No TLS option, no message size cap | `transport.py`, `main.py` | `KAFKA_CA_FILE` for `SASL_SSL`; 64 KB cap; opt-in idempotent producer | code review (no TLS broker available) |
| 28 | L | Simulator artefacts: tyres refilled while driving; challenge answers read from healthy sensors while telemetry came from broken ones | simulator | refill at a stop (driver pulls over); answers from the same sensors | eval 0 false |
| 29 | L | Dashboard showed one status; couldn't tell demo / stale / disconnected / no data | `bridge`, `index.html` | status model + 5 s status broadcast | UI smoke, `test_snapshot_status_distinguishes_demo` |

Also delivered from the previous plan: circular tower ranges with per-tower power, LTE-style handover,
trilateration, signed sensors, maintenance tickets, trip audits (random / suspicion / on demand) with a
hash chain, planned trips with a spoof point (console), the simulator's true track on the map
(labelled, never seen by the detector), and the dashboard panels for tickets and audits.

---

## C. Red-team report

**Method.** `tools/redteam_full.py`: for each of 59 scenarios, two seeds, 6 attacked cars per seed out of
24, 4 min clean warm-up then a 7-min attack. The complete detector runs: signed sensors, challenges,
trip audits with the learned map, maintenance. "Caught" = an alert or repair ticket on the attacked car.
Every other car is watched for false flags. Sensor attacks are forged **at the source** (valid
signatures): the realistic case of a compromised ECU or CAN injection before the security module.

**False positives:** 0 clean cars flagged in 2,124 car-runs.

**Before → after this round** (same harness, `redteam_full_baseline.txt` vs `redteam_full.txt`):

| Attack | Before | After |
|---|---|---|
| odometer rollback 5 km | 0/12 | 12/12 (1 s) |
| one tyre +6 psi | 0/12 | 12/12 (2 s) |
| GPS altitude +250 m | 0/12 | 12/12 (10 s) |
| fake acceleration | 0/12 | 12/12 (10 s) |
| cell signal +15 dB | 0/12 | 12/12 (73 s) |
| cell report replay | 5/12 | 12/12 (45 s) |
| fuel +8 L | 10/12 (209 s) | 12/12 (1 s) |
| odometer replay | 12/12 (67 s) | 12/12 (1 s) |

**Successful evasions (still open):**
- **Owned telematics unit** (`coordinated_full`: GPS, wheels, odometer, gyro and cells all forged
  consistently, challenge answers too): flagged on 12/12 cars, but labelled an attack on only 1/12. The
  rest show up as sensor faults. This is the architectural limit.
- **Satellite count forged:** 0/12. Not treated as evidence (modern receivers legitimately see 20–40).
- **Fuel replay** (values 60 s old): 0/12. Indistinguishable from a real gauge.
- **Slow fuel creep** (+0.003 L/s): 7/12 in 7 min, 10/12 in 15 min.
- **Slow stealth GPS:** road-following 0.3 m/s 11/12 (worst miss 129 m); periodic hops 11/12 (one car to
  756 m); drift hidden as an urban canyon 10/12 (worst miss 212 m, median catch 272 s).

**Detection latency (median):** fast GPS spoofing 3–11 s; stealth 54–144 s; post-signing tampering 1 s;
source-forged sensors 1–143 s (wheel bias 134 s, RPM random 143 s, fuel frozen 328 s).

**Trip audit alone** (`tools/audit_drift_test.py`, 12 cars, 0.3–1.0 m/s for 25 min, 12 clean cars): all
12 attacked cars' audits turn evidence/far as the offset grows; 8/12 reach `audit_confirmed`; 0 clean
cars alerted. The audit resolves roughly 300–600 m (cell geometry), so it backs up the per-fix checks
rather than replacing them.

---

## D. Test execution log (commands run in this session, actual results)

| Command | Result |
|---|---|
| `python tools/acceptance.py` | 40 PASS, 0 FAIL, "ALL PASSED" (`logs/acceptance.txt`) |
| `python -m pytest -q tests/` | 39 passed (`logs/pytest.txt`) |
| `python tools/eval_detector.py` (seed 7) / `--seed 11` | 54/54 and 53/53 detected; 0 false alerts of any label |
| `python tools/clean_stress.py` | 192 vehicle-h: 0 attack, 3 `sensor_fault` (dr_residual, multipath) |
| `python tools/clean_long.py --seed 11/13/19/29 --minutes 90` | 144 vehicle-h, full stack: 0 attack, 0 tickets, 1 `sensor_fault` (dr_residual); 0 detector errors |
| `python tools/restart_test.py` | 3 seeds: 24 resets each, 0 false alerts; attack-then-restart flagged as suspicious reset |
| `python tools/redteam_full.py --seeds 3,5 --attack-s 420` | see C; wall 908 s on one core |
| `python tools/audit_drift_test.py` | 8/12 confirmed, 0 clean alerts |
| `python tools/bench.py` | below |
| `python tools/ui_smoke.py` | 9/9 checks, 0 JavaScript errors, screenshot `ui_smoke.png` |
| Image layout + offline install (`pip install --no-index --find-links=wheels`, Python 3.11) | installed; all four components start via `start.sh`; dashboard `/health` reports `disconnected` with no broker |
| `docker build` | **BLOCKED**: the sandbox cannot reach Docker Hub (`python:3.11-slim` not resolvable) |

**Performance** (`tools/bench.py`, one core; it ran beside the red team on a 2-core machine):

| Cars | Messages | msg/s | p50 ms | p95 ms | p99 ms | max ms | Peak RSS (process) | Errors |
|---|---|---|---|---|---|---|---|---|
| 24 | 2,880 | 3,338 | 0.29 | 0.43 | 0.53 | 5.2 | 56 MB | 0 |
| 100 | 12,000 | 3,198 | 0.31 | 0.44 | 0.52 | 2.4 | 108 MB | 0 |
| 500 | 60,000 | 3,023 | 0.32 | 0.47 | 0.58 | 8.6 | 402 MB | 0 |
| 1,000 | 120,000 | 3,188 | 0.31 | 0.42 | 0.49 | 11.5 | 766 MB | 0 |

RSS includes the simulator and the whole pre-generated stream, so it overstates the detector's own memory.
Not measured: broker throughput, end-to-end alert delivery latency through Kafka, dropped or duplicate
messages on a real broker (no broker reachable from here).

**Environment limits:** no Docker Hub, no Kafka/NATS broker, map tiles offline (UI test without
basemap), 2 CPU cores.

---

## E. Readiness

| Area | Verdict | Why |
|---|---|---|
| Functional readiness | **PASS** | all acceptance, regression, evaluation and UI tests pass on simulated data |
| Security readiness (hackathon demo) | **PASS** | every vulnerability found has a passing regression test |
| Security readiness (real vehicles) | **FAIL** | plaintext Kafka transport, one shared sensor key standing in for per-device HSM keys, dashboard without per-user auth |
| GPS spoofing detection | **PASS** | 100% of fast attacks, 94/96 stealth, 0 false attacks in 336 clean vehicle-h; slow stealth limits documented |
| Multi-sensor attack resistance | **PASS** with one exception | 227/228 source-forged wheel/odometer/IMU/RPM, tyres 100%, cells 100%, tampering 100%; owned telematics unit is mostly called a fault, not an attack |
| Performance | **PASS** (detector only) | ~3,000 msg/s per core, p99 < 0.6 ms at up to 1,000 cars; broker path NOT TESTED |
| Dashboard | **PASS** | renders all new panels, no JS errors, status states, safe rendering |
| Deployment | **BLOCKED** | image build not possible here; layout, offline install and all four start-ups verified instead |
| Hackathon demonstration | **PASS** | pending: real Condense deploy test and the Kafka password rotation |

### Remaining risks before any real-vehicle deployment
1. Validate on real data (Oligeri et al. dataset, then a pilot fleet): every threshold here is tuned on the simulator's noise model.
2. Calibrate the cell model per tower from real traffic; real shadowing (6–8 dB) weakens challenges, trilateration and the cell-signal check.
3. Per-device keys in secure hardware (HSM/SHE) instead of one shared `SENSOR_KEY_SECRET`; key rotation.
4. TLS on the broker (`SASL_SSL`), topic ACLs per producer, network isolation.
5. Real authentication on the dashboard (SSO, roles); `VIEW_TOKEN` is a shared secret, not per-user access.
6. Compromised telematics unit: needs outside evidence (network-side cell measurements, roadside checks, other cars).
7. The urban-multipath maintenance false positive (~1 per 84 vehicle-h) at fleet scale.
8. Kafka password rotation (still pending with the organisers); the detector's broker path, real outage behaviour and idempotence are untested against Condense.
