# ShadowCheck Round 5: real data

Round 4 was measured only on our own simulator. Round 5 runs the detector on **public real-world
recordings**, including **real over-the-air jamming and spoofing** from Jammertest 2024 (Norway). It
adds three detection methods that work on what real receivers report, and it says plainly where the
detector still fails.

All numbers below were produced by `tools/replay_real.py` in this session. The raw output is in
`reports/realdata/`.

---

## 1. Datasets: links and what each one gives us

| Dataset | Links | Real attack? | What it has | Used for |
|---|---|---|---|---|
| **VAARA** (Univ. of Vaasa, Jammertest 2024) | data: https://github.com/UniVaasaDigiEco/VAARA · paper: Yliaho et al., IEEE/ION PLANS 2025, https://doi.org/10.1109/PLANS61210.2025.11028414 · event: https://jammertest.no/ | **Yes**: over-the-air jamming, spoofing, meaconing | Android GnssLogger (GPS fix, per-satellite C/N0 + used-in-fix, **AGC**, **network (NLP) position**, phone IMU), u-blox UBX, NMEA, logged test windows | real-attack detection + false alarms on a test range |
| **comma2k19** (comma.ai) | data + code: https://github.com/commaai/comma2k19 (1-min sample in repo; full ~100 GB) · paper: https://arxiv.org/abs/1812.05752 · mirror: https://huggingface.co/datasets/commaai/comma2k19 | No (clean) | u-blox + phone GNSS, per-satellite C/N0, **CAN wheel speeds (4 wheels)**, IMU | false alarms of the physics checks; injected attacks |
| **Oligeri et al.** (HBKU) | data: https://github.com/cri-lab-hbku/gps-spoofing-detection-cellular · papers: WiSec 2019 https://doi.org/10.1145/3317549.3319719 , Computer Networks 2022 https://doi.org/10.1016/j.comnet.2022.109230 | No (spoofing was emulated) | GPS, serving + neighbour cells (CID/LAC/dBm), Android network position, cell database | network-position check; injected attacks |
| **TEX-CUP** (UT Austin) | page: https://radionavlab.ae.utexas.edu/?p=2698 · file list: https://rnl-data.ae.utexas.edu/texcup/readme.txt · paper: https://arxiv.org/abs/2005.00709 | No (clean, dense urban) | raw IF, u-blox, 3 IMUs, cm-level ground truth; **no CAN / wheels** | **not done**: host unreachable from this sandbox and file formats not documented (see §6) |
| Lille multi-vehicle (for later) | https://doi.org/10.57745/3C63J0 | Skydel-generated spoofing (over-the-air or cabled: not stated) | 3 cars: GNSS, IMU, **CAN**, LiDAR | correlator test (not done) |
| Related, not usable here | TEXBAT https://radionavlab.ae.utexas.edu/texbat · FGI repositories https://www.maanmittauslaitos.fi/en/node/17698 | yes | raw I/Q radio samples only | would need a software receiver first |

---

## 2. What was built

| File | What it does |
|---|---|
| `tools/realdata/common.py` | Shared helpers: message builder, JSONL writer/reader, odometer from wheel speed, gyro-sign calibration |
| `tools/realdata/comma2k19.py` | comma2k19 segments → ShadowCheck telemetry (1 Hz). Joins the segments of one route. Handles the `|`→`_` folder names used on Windows |
| `tools/realdata/vaara.py` | GnssLogger `.txt`/`.txt.xz` → telemetry, with Jammertest test windows as ground truth |
| `tools/realdata/oligeri.py` | Oligeri traces → telemetry. Network position is Android NLP, or else a signal-weighted cell-database centroid |
| `tools/replay_real.py` | Replays converted files through the production detector: `clean` (false alarms), `inject` (jump / drift / freeze / bigjump into real tracks), `windows` (real attack windows) |
| `transforms/detector/detector.py` | 3 new methods + fleet sensor profile (below) |
| `tests/test_realdata_methods.py` | 15 tests for the new methods and the profile |

**Rules the adapters follow.**
- Nothing is invented. A sensor the dataset lacks is left out of the message and listed in the file's profile.
- The detector learns about missing sensors from the server-side `ABSENT_SENSORS` setting, never from the message. A message that leaves sensors out without a matching profile still fails validation. This is tested.
- The only derived values are labelled in the file header: the comma2k19 odometer (integrated wheel speed), and the Oligeri speed and heading (from consecutive GPS fixes).
- Ground truth travels in a `_truth` key that the detector ignores.

---

## 3. The three new methods

### 3a. AGC: RF power in the GNSS band (`gnss_interference`)
**How it works.** GNSS signals arrive below the noise floor, so the receiver's automatic gain control (AGC) is set by noise. Extra RF power in the band (a jammer, or a spoofer transmitting above the real signals) makes the receiver turn its gain **down**. A broken antenna does the opposite.
- The detector learns each car's own AGC level. When the receiver also reports L5, it uses the L1-minus-L5 difference, which cancels common gain drift.
- It flags a drop of 6 dB or more, or of 2.5 dB or more together with C/N0 falling 3 dB (or the fix lost), for 5 s.
- Real data that set these numbers: clean VAARA driving moves GPS-L1 AGC by about ±1 dB around the car's level. Jammertest pulled it down by **3 to 33 dB** (2.6.1: −3 dB with C/N0 −5 dB; 2.6.2/2.6.3: AGC from 33 to ~2 dB while L5 stayed flat).
- **Classification.** Interference is a spoof/jam signature, so it gives the `suspected_attack` label. A lost or frozen fix during interference is **not** turned into a "repair the receiver" ticket. A unit test caught this bug, and it is fixed.

### 3b. Cross-constellation / cross-receiver consistency (`constellation_split`, `receiver_disagreement`)
**Signal domain** (`gps.const`):
- A constellation that normally gives 5 or more satellites to the fix drops to 1 or fewer, while another constellation keeps 60% or more of its usual share.
- Natural blockage removes satellites of every constellation. Jammertest's L1/E1 attacks removed GPS and Galileo while **BeiDou kept the fix** (seen directly in the data).

**Position domain** (`gps.solutions`):
- Fixes from separate constellation groups must agree with the primary fix. If they don't, that's `constellation_split`, a spoof signature.
- So must a second receiver. If it doesn't, that's `receiver_disagreement`, which could be a fault, so it is kinematic evidence only.
- Learned per pair. Threshold: more than max(60 m, 5× the usual separation) for 5 s.

### 3c. Network position as an independent position (`network_position_mismatch`)
**What it compares.** GPS against the cell/Wi-Fi position (Android NLP, the modem's cell position, or a cell-database centroid). A GNSS spoofer cannot move it.

**What real data showed:**
- **Bleik (VAARA):** NLP was 1.3 km off (median), up to 10 km in clean driving, while claiming about 3.8 km accuracy. There were lone **36 km** outliers.
- **Doha (Oligeri):** the cell-database centroid was up to **3.9 km** off while claiming 500 m. Android NLP was **stuck on one position for a whole 30-minute drive** in 4 of 5 traces that have it.

**So the rule:**
- judge the last 5 *distinct* network positions;
- 4 of them must be farther than max(4× accuracy, **5 km**);
- a repeated position is not new evidence.

This is a **gross-jump check only** (5 km or more). Trying to make it finer produced false alarms on both datasets; those tries are documented in §5.

### Fleet sensor profile (`ABSENT_SENSORS`)
- The vehicles in these datasets have no tyres, fuel, RPM or cells, and some have no wheels. Before this round, every such message failed validation.
- `ABSENT_SENSORS` (Condense ENV, or `Detector(absent=...)`) lists sensors the fleet does not have. Their checks are skipped, but values that *are* present are still range-checked.
- An `hdop` entry means the receiver gives no HDOP: fixes are judged as nominal instead of "degraded".
- A `cn0` entry means GPS-vs-wheels disagreement is still reported, as a fault to check.

**Also changed:** `gps_dropout` now needs **10 s** without a fix (it was 3 s), set with `GPS_DROPOUT_N`. Real receivers lose the fix for a few seconds under bridges or when the logger stalls. Three seconds was tuned on the simulator.

**Cost on the simulator:** a simulated receiver dropout is now caught in 10 s instead of 3 s.

### Regression check on the simulator (final code)
| Run | Result |
|---|---|
| `tools/acceptance.py` | ALL PASSED (`reports/logs/acceptance_round5.txt`) |
| `pytest tests/` | 54 passed (39 existing + 15 new) |
| `tools/eval_detector.py` seeds 7 / 11 | 54/54 and 53/53 detected, 0 false alerts of any label |
| `tools/clean_long.py --seed 11 --minutes 60` (full stack) | 24 vehicle-hours: 0 alerts, 0 tickets, 0 errors |

The red team (`tools/redteam_full.py`, about 15 minutes) was **not** re-run this round.

---

## 4. Results on real data

### 4a. VAARA: real jamming and spoofing at Jammertest 2024 (7 phone recordings, 3 days)
`reports/realdata/vaara_windows.txt`

| | Round 4 checks only (new inputs removed) | **Round 5** |
|---|---|---|
| Jamming windows detected | **0 / 5** | **4 / 5** (all 4 as `suspected_attack`) |
| Spoofing windows detected | 6 / 12 (2 as attack, the rest as GPS dropouts) | **10 / 12** (6 as attack) |
| Time to first alert (detected windows) | n/a | 0 to 202 s for most; 571 s and 685 s for two |
| Security alerts outside the logged windows | 4 | 7 in 13.2 h (see below) |
| Maintenance alerts outside windows (`gps_dropout`) | 22 | 22 |

Run `python tools/replay_real.py <vaara files> --mode windows` for every window and its signals.

**How to read this honestly:**
- The phones have **no wheels and no odometer**. So the Round 4 physics checks (dead reckoning, wheel speed, stop creep, jump vs odometer) cannot run here. That is why Round 4 caught almost nothing.
- The two **missed** spoofing windows:
  - 2.6.1 (first run) on a phone that logs no AGC;
  - 2.4.12 on a phone that logged no signal data at all in that window (no AGC, no C/N0, only fixes). There was nothing to judge.
- The one missed jamming window had only 154 s of overlap at the end of a recording.
- The **7 security alerts outside the windows:**
  - 3 are within 8 minutes of a logged window. These are most likely the same transmitter ramping up or down; the 08:56 alert has AGC already 30 dB down, 3 minutes before window 2.6.2 opens.
  - 4 are unexplained, all on one phone (C/N0 51–52 dB-Hz with zero satellites used in the fix, which is itself a spoofing pattern).
  - VAARA's metadata only lists the tests that team took part in, and Jammertest ran others.
  - **Upper bound: 0.53 security false alarms per vehicle-hour on an active jamming range. Real fleets are untested.**
- The **22 `gps_dropout`** episodes are real multi-minute gaps where the phone logged no GPS fix. They are maintenance alerts, not security alerts. On a real fleet they would be tickets for a receiver/logger problem.
- **Labels:** 4 of the 10 detected spoofing windows were labelled `sensor_fault` (from the dropout) rather than `suspected_attack`. That happened on phones without AGC.

### 4b. Oligeri (Doha): 13 clean traces, 5.5 vehicle-hours, GPS + cells only
`reports/realdata/oligeri_clean.txt`, `oligeri_inject.txt`

| | Result |
|---|---|
| False alarms, clean | **0** in 5.5 vehicle-hours |
| Injected 50 km jump | **15 / 26**, median 14 s; the misses are traces whose Android network fix is stuck (stale) |
| Injected 1 km jump | **0 / 26** |
| Injected drift 1 m/s (5 min) | **0 / 26** |
| Injected freeze | 2 / 26 |

All detections are labelled `sensor_fault`: the network position alone cannot tell spoofing from a broken receiver. **With GPS + cells only, ShadowCheck catches gross jumps and nothing finer.** Catching drift needs wheels or an IMU, or a receiver that reports AGC and constellations.

### 4c. comma2k19: pipeline proof only
`reports/realdata/comma_example_clean.txt`
- The 1-minute example segment converts and replays cleanly: 0 alerts, 0 invalid messages.
- GPS speed matches CAN wheel speed within about 1 km/h, and the two receivers agree within 1–5 m.
- **No false-alarm rate and no injected-attack numbers yet.** 59 s is shorter than the 3-minute warm-up, and the full dataset (Hugging Face / Azure) cannot be reached from this sandbox. Commands to run it on a downloaded chunk are in §7.

---

## 5. Tuning done on real data (so it can be checked)

| Change | Why (real evidence) |
|---|---|
| `CONST_BASE_MIN` 4 → 5, and the kept constellations must still supply 5 or more satellites | weak phone with a BeiDou baseline of 4.0 triggered at 08:02 |
| Network: 4 of the last 5 *distinct* positions, not 3 in a row | lone 36 km NLP outliers (VAARA) |
| `NET_MIN_M` 3 km → 5 km | Oligeri cell-DB centroid 3.9 km off |
| Tried, then **reverted**: counting a repeated network position every 30 s | raised Oligeri big-jump detection 15 → 24/26 but gave 4 false alarms. The NLP was stale (stuck on one value for 30 minutes) |
| VAARA phone gyro profiled as absent | a phone in a holder is not a vehicle-fixed gyro. With no odometer it only fed the gyro-fault check (2 long false tickets) |
| `gps_dropout` 3 s → 10 s | short real dropouts |

**Overfitting warning.** These thresholds were set on the same recordings they are reported on. The independent check would be a held-out set: other VAARA phones and days, and the full comma2k19.

---

## 6. Not done

- **TEX-CUP.** The UT host could not be reached from here, and its readme does not document the file formats (u-blox NMEA, ATLANS ground truth, LORD/Bosch IMU logs). An adapter written blind would be guesswork. To do it: download `2019May09-rover/{ublox,lord,atlans}` and paste the first 20 lines of each.
- **comma2k19 at scale** (§4c).
- **Meaconing** (Jammertest 3.1.3, evening of day 3): no VAARA phone recording covers it.
- **u-blox UBX** files in VAARA (MON-RF jamming indicator, AGC, per-constellation data) are not parsed yet.
- **Per-constellation position solutions** from raw pseudoranges: needs broadcast ephemerides (not in the phone logs) and a positioning engine. The detector accepts `gps.solutions` when a receiver or post-processor provides them.

---

## 7. Commands (Windows PowerShell)

```powershell
pip install numpy                     # adapters only (the detector needs nothing new)

# VAARA (real attacks) - clone and convert one phone log
git clone --depth 1 https://github.com/UniVaasaDigiEco/VAARA ..\VAARA
python tools\realdata\vaara.py --log ..\VAARA\2024-09-11\Morning_Motorcade\Test_1\mobile1\gnss_log_2024_09_11_09_34_52.txt.xz `
    --meta ..\VAARA\Jammertest_metadata.json --out data\real\vaara_d2_m1.jsonl --vid VAARA_d2m1
python tools\replay_real.py data\real\vaara_*.jsonl --mode windows

# Oligeri
git clone --depth 1 https://github.com/cri-lab-hbku/gps-spoofing-detection-cellular ..\olig
Expand-Archive ..\olig\Data.zip -DestinationPath ..\olig\x
python tools\realdata\oligeri.py --data ..\olig\x --out data\real\oligeri.jsonl
python tools\replay_real.py data\real\oligeri.jsonl --mode clean
python tools\replay_real.py data\real\oligeri.jsonl --mode inject --trials 26

# comma2k19 - the example segment, then a downloaded chunk
git clone --depth 1 https://github.com/commaai/comma2k19 ..\comma2k19
python tools\realdata\comma2k19.py --src ..\comma2k19\Example_1 --out data\real\comma_example.jsonl
python tools\realdata\comma2k19.py --src D:\comma2k19\Chunk_1 --out data\real\comma_chunk1.jsonl
python tools\replay_real.py data\real\comma_chunk1.jsonl --mode clean
python tools\replay_real.py data\real\comma_chunk1.jsonl --mode inject --trials 30
```

Converted files go in `data/real/`. They are git-ignored, because the VAARA ones are 1 to 9 MB each.

---

## 8. Licences of the data
- **VAARA:** the repository states no licence file. Use it for evaluation and cite it; don't redistribute the raw files.
- **comma2k19:** MIT.
- **Oligeri:** GPL-3.0 (the repository's LICENSE).

We publish **only our converted results**, never the datasets.
