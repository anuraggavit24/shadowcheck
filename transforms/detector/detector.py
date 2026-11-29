"""
ShadowCheck detector - per-vehicle consistency checks.

Pure logic, no I/O: feed it telemetry dicts with Detector.process(msg, now) and it
returns the events to publish. Every GPS fix is checked against the vehicle's
"physical shadow" - signals a GNSS spoofer does not control:

  odometer + IMU yaw  -> dead-reckoned track      (slow drift, regional spoof)
  odometer            -> distance between fixes    (position jumps)
  CAN wheel speed     -> GPS speed                 (speed mismatch)
  serving cell tower  -> plausible position area   (jumps / long drifts)
  GNSS signal stats   -> spoofer signature         (strong, flat C/N0)
  server clock        -> message timestamp         (time spoofing)
  tyre pressures      -> thermal model             (leaks / punctures)
  engine rpm/ignition -> GPS speed                 (car idling, GPS says moving)
  fuel level          -> distance driven           (leaks / siphoning)
  Galileo OSNMA       -> authentication lost       (capable receivers only; adds evidence,
                                                    never switches a check off)
  challenge-response  -> extra truthful readings on demand (see challenge.py)
  Round 5, validated on real recordings (VAARA / Jammertest 2024, Oligeri et al., comma2k19):
  receiver AGC        -> RF power in the GNSS band     (jamming, high-power spoofers)
  constellations      -> some drop out / disagree      (band-selective attacks: GPS+Galileo hit, BeiDou not)
  network position    -> cell / Wi-Fi position         (gross jumps; km-accurate at best)
  fleet sensor profile (ABSENT_SENSORS) for vehicles that lack some sensors (phones, no CAN)

Labels: suspected_attack, sensor_fault, data_quality.
Fleet-level correlation (single vs regional) is done downstream by the correlator.
"""

import csv
import hashlib
import math
import os
import re
import uuid
from collections import OrderedDict, deque

from maintenance import Maintenance
from radio import range_scale, rssi_to_m

EARTH_R = 6371000.0

# evidence weights: confidence = 1 - prod(1 - w * strength)
WEIGHTS = {
    "position_jump": 0.60,
    "tower_mismatch": 0.60,
    "clock_anomaly": 0.60,
    "gnss_anomaly": 0.45,
    "dr_residual": 0.45,
    "speed_mismatch": 0.35,
    "off_road": 0.45,
    "creep_while_stopped": 0.60,
    "jump_while_stopped": 0.60,
    "altitude_mismatch": 0.45,
    "altitude_impossible": 0.60,      # >150 m off the terrain with a good fix: no road does that
    "cell_signal_inconsistent": 0.45, # serving-cell signal strength contradicts the GPS distance
    "odometer_rollback": 0.70,
    "tyre_reading_jump": 0.60,
    "imu_accel_fault": 0.70,
    "fuel_reading_rise": 0.60,
    "gps_dropout": 0.70,
    "gps_frozen": 0.70,
    "tyre_pressure_loss": 0.70,
    "engine_vs_gps": 0.35,
    "osnma_lost": 0.30,          # never enough on its own (benign losses happen)
    "challenge_failed": 0.60,
    "challenge_unanswered": 0.25,
    "fuel_loss": 0.70,
    "sensor_tampered": 0.70,
    "wheel_sensor_fault": 0.70,
    "odometer_fault": 0.70,
    "gyro_fault": 0.70,
    "tyre_sensor_fault": 0.70,
    "fuel_sensor_fault": 0.70,
    "rpm_sensor_fault": 0.70,
    "audit_gps_inconsistent": 0.45,   # never enough alone: confirmed by a challenge
    "challenge_disagrees": 0.30,      # mild cell disagreement: support only
    "audit_confirmed": 0.75,          # trip audit flagged GPS AND fresh cell readings disagree
    "can_inconsistent": 0.60,
    # Round 5 (real-data methods)
    "gnss_interference": 0.60,         # GNSS-band AGC collapsed (+ C/N0 down): RF power that is not satellites
    "constellation_split": 0.55,       # some constellations drop out of the fix / disagree while others are fine
    "receiver_disagreement": 0.40,     # two receivers on the car disagree on position
    "network_position_mismatch": 0.50, # GPS far from the cell/Wi-Fi network position (independent of GNSS)
}
# signals a GNSS spoofer produces but a broken receiver does not
SPOOF_SIGNATURE = {"position_jump", "gnss_anomaly", "clock_anomaly", "creep_while_stopped",
                   "jump_while_stopped", "osnma_lost", "challenge_failed", "sensor_tampered",
                   "audit_confirmed", "gnss_interference", "constellation_split"}
# signatures that only show a GPS fix moving while the car is still. Real multipath at a standstill
# produces them too, so on their own they are a maintenance check plus a challenge, not an attack.
STATIONARY_SIGNATURE = {"creep_while_stopped", "jump_while_stopped"}
# stationary check: wheels and IMU say the car is still, so the GPS fix must not move.
# Odometer/tyre errors scale with distance driven and are zero when stopped; a spoofer's
# drift grows with time and keeps going at a red light.
STOP_WHEEL_KMH = 0.5
STOP_MIN_FIXES = 10
CREEP_MIN_MS = 0.15        # fitted creep speed
CREEP_MIN_M = 6.0          # fitted displacement over the stop
CREEP_T_STAT = 6.0         # creep speed / its standard error (re-tested every second: be strict)
CREEP_CONFIRM_N = 5        # consecutive passing evaluations needed
# sequential test (SPRT) on the Doppler speed field while stopped: H0 = still receiver
# (|N(0, SPRT_SIGMA)|), H1 = creeping at >= SPRT_MU1. Fixed false-alarm rate per stop.
SPRT_SIGMA = 0.06          # m/s, stationary Doppler speed noise (receiver spec ~0.05)
SPRT_MU1 = 0.12            # m/s, smallest creep we want to catch
SPRT_ACCEPT_H1 = math.log(1e4)    # ~1e-4 false alarms per stop
SPRT_ACCEPT_H0 = -math.log(1e2)   # accept "still" and restart the test
# degraded signal (urban canyon / multipath): judged on HDOP and satellite drop
DEGRADED_HDOP = 2.0
DEGRADED_SAT_DROP = 3
SAT_DROP_WINDOW = 3        # ... within this many fixes
CREEP_MAX_HDOP = 2.0       # only judge creep while signal quality is good (multipath wanders)
# A "degraded signal" claim (high HDOP / satellites lost) switches checks off, and HDOP and the
# satellite count come from the receiver - which a spoofer controls. So the claim must be backed
# by what real multipath does to the signal (C/N0 drops several dB or turns noisy), and checks
# are only suppressed for a limited share of the time.
DEGRADED_CN0_DROP = 3.0     # dB below the car's own clean-signal level
DEGRADED_CN0_NOISY = 1.5    # dB std over the last few fixes
DEGRADED_BUDGET_S = 180     # at most this much suppression ...
DEGRADED_BUDGET_WIN_S = 300 # ... per this window; beyond that the checks run regardless
# engine vs GPS: wheels still, engine idling (or ignition off), GPS says the car is moving
ENGINE_IDLE_RPM = 1100
ENGINE_GPS_KMH = 25.0
# fuel: consumption well beyond what the distance driven and idling explain
FUEL_WIN_S = 180
FUEL_MIN_SPAN_S = 120
FUEL_L_PER_KM_MAX = 0.13    # generous upper bound for a car (normal ~0.065-0.085)
FUEL_IDLE_L_PER_H = 1.5
FUEL_EXCESS_L = 0.6
# OSNMA: a receiver that normally authenticates and then stops, with a good signal
OSNMA_SEEN_N = 10
OSNMA_LOST_N = 3
# GPS disagrees with the physical shadow - spoofing OR receiver fault
KINEMATIC = {"dr_residual", "speed_mismatch", "tower_mismatch", "off_road", "altitude_mismatch",
             "altitude_impossible", "cell_signal_inconsistent",
             "engine_vs_gps", "challenge_unanswered", "audit_gps_inconsistent", "challenge_disagrees",
             "receiver_disagreement", "network_position_mismatch"}
# map-based signals: maps have gaps (village roads, compounds, petrol pumps) and terrain models
# ignore bridges, so these only ever ADD weight to other evidence - never alert on their own
MAP_ONLY = {"off_road", "altitude_mismatch"}
# evidence that never forms a label on its own (map gaps; a trip audit needs a challenge to confirm)
SUPPORT_ONLY = MAP_ONLY | {"audit_gps_inconsistent", "challenge_disagrees"}
OFF_ROAD_MIN_KMH = 15.0    # parking lots / pumps / compounds are slow
OFF_ROAD_M = 35.0          # GPS this far from any mapped road ...
ALT_TOL_M = 45.0           # ... or this far above/below the terrain model
PERSIST_N = 5              # ... for this many consecutive fixes
TOWER_RANGE_FACTOR = 1.3  # clean fleet: max seen 0.85 x radius (99.9% under 0.65); jumps are km-scale
STRUCTURE_M = 40.0         # within this of a mapped bridge/tunnel: skip the altitude check
SUSPICION_TRIGGERS = SPOOF_SIGNATURE | (KINEMATIC - {"dr_residual"})
FAULT_ONLY = {"gps_dropout", "gps_frozen", "tyre_pressure_loss", "fuel_loss", "wheel_sensor_fault",
              "odometer_fault", "gyro_fault", "tyre_sensor_fault", "fuel_sensor_fault", "rpm_sensor_fault",
              "can_inconsistent", "odometer_rollback", "tyre_reading_jump", "imu_accel_fault",
              "fuel_reading_rise"}
HEADING_GAIN = 0.01        # per second: how fast GPS heading corrects the IMU heading when clean
SUSPICION_HOLD_S = 60      # freeze heading correction this long after any suspicious signal
ATTACK_STICKY_S = 300      # after an attack label, GPS disagreement on that car stays "attack"
STICKY_SIGNALS = {"dr_residual", "tower_mismatch", "off_road", "altitude_mismatch"}  # position-type only
SEED_STRAIGHT_N = 3        # trusted heading is seeded from GPS only after this many straight fixes:
SEED_MAX_YAW_DPS = 1.5     #   GPS heading lags in a turn, and a seed taken mid-turn is several
SEED_MAX_HDG_STEP = 2.0    #   degrees off, which dead reckoning turns into ~100 m within two minutes
RESYNC_GAIN = 0.2          # per second: on winding roads (no straight stretch) converge on GPS heading
RESYNC_OK_DEG = 3.0        #   until it agrees within this ...
RESYNC_OK_N = 10           #   ... for this many consecutive fixes
GYRO_CHUNK_S = 60          # accepted straight fix-pairs are summed into chunks of this many seconds
GYRO_BIAS_ALPHA = 0.2      # weight per chunk once enough chunks are known
GYRO_BIAS_MAX = 0.5        # deg/s: a learned bias beyond this is rejected (a fault, not calibration)
GYRO_BIAS_DEADZONE = 0.03  # deg/s: smaller estimates are estimation noise and are not applied
GYRO_BIAS_MIN_S = 120      # straight driving needed before any bias is applied

DR_WINDOW_S = 120          # dead-reckoning window
DR_MIN_SPAN_S = 60         # need at least this much history to evaluate
WARMUP_S = 60              # history needed before full confidence
CLEAR_AFTER_S = 20         # label clears after this long without evidence
REEMIT_EVERY_S = 15        # active alerts are re-published at most this often
DEDUP_CAPACITY = 100_000
TS_MAX_MS = 10 ** 14       # device timestamps are epoch milliseconds
# store-and-forward: after a coverage gap the unit uploads its buffer in a burst. Those
# messages are late, not wrong: judge them on the device's own clock until the backlog drains.
LATE_MS = 3000             # this far behind the learned clock offset = late delivery
LONG_GAP_S = 5.0           # no usable data this long: heading integration is lost, re-seed
BURST_MAX_STEP_S = 2.0     # largest device time step trusted over arrival time in a burst
ODO_BACKWARDS_KM = 0.05    # odometer running backwards by more than this = rollback (never a reboot)
ODO_ROLLBACK_HOLD_S = 300
ALT_IMPOSSIBLE_M = 150.0   # flyovers / bridges are tens of metres; >150 m off the terrain is not a road
TYRE_JUMP_PSI = 3.0
FUEL_RISE_L = 2.0          # fuel level rising this much while driving (no pump stop) = forged / faulty gauge        # pressure cannot change this much in one second while driving
CELL_RSSI_WIN = 60         # serving-cell signal vs GPS distance: running window (messages)
CELL_RSSI_TOL_DB = 10.0    # mean log-distance error (dB) beyond this (~6 sigma of a 60 s mean with 10 s fading)
# --- Round 5: methods validated on real data (VAARA / Jammertest 2024, comma2k19, Oligeri et al.) ---
# AGC: the receiver's automatic gain control drops when extra RF power is in the band. Real clean
# driving (VAARA phones) moves the GPS-L1 AGC by about +-1 dB around the car's own level (slow drift
# over hours); Jammertest jamming/spoofing pulled it down 3 to 33 dB.
AGC_LEARN_N = 30           # samples before the car's own AGC level is trusted
AGC_ALPHA = 0.02           # slow baseline: follows temperature drift, not an attack
AGC_JAM_DB = 6.0           # drop alone that means RF interference ...
AGC_SOFT_DB = 2.5          # ... or a smaller drop together with C/N0 falling
AGC_SOFT_CN0_DB = 3.0
AGC_N = 5                  # consecutive seconds
AGC_HOLD_S = 30
# constellation consistency, signal domain: natural blockage (bridge, canyon) takes satellites of every
# constellation; a jammer/spoofer on one band (GPS L1 / Galileo E1) takes only those.
CONST_BASE_MIN = 5.0       # constellation normally contributes at least this many satellites to the fix
CONST_LOST_USED = 1        # ... and now contributes at most this many
CONST_KEEP_FRAC = 0.6      # while another constellation keeps >= 60% of its usual count
CONST_LEARN_N = 60
CONST_N = 5
CONST_HOLD_S = 30
# constellation / receiver consistency, position domain (per-constellation fixes or a second receiver)
SOL_MIN_M = 60.0
SOL_K = 5.0                # ... or this many times the pair's usual separation
SOL_N = 5
# network position (Android NLP / modem cell position / cell-database centroid). Real accuracy is poor:
# in rural Bleik the network fix was 1.3 km off (median), up to 10 km, while claiming ~3.8 km.
NET_K = float(os.getenv("NET_K", "4.0"))
NET_MIN_M = float(os.getenv("NET_MIN_M", "5000"))   # Oligeri cell-DB centroid: up to 3.9 km off while claiming 500 m
NET_MAX_AGE_S = 30.0
NET_WIN = 5                # judge the last 5 DISTINCT network positions ...
NET_BAD_OF_WIN = 4         # ... and need 4 of them far away (Android NLP has lone 36 km outliers)
NET_HOLD_S = 60
# a real receiver loses the fix for a few seconds under bridges, in car parks, or when the logger stalls
# (VAARA phones: 17 short dropouts in 13 h); a broken receiver stays dark. 3 s was tuned on the simulator.
GPS_DROPOUT_N = int(os.getenv("GPS_DROPOUT_N", "10"))
# sensors a vehicle simply does not have (server-side fleet profile, never taken from the message)
SENSOR_NAMES = {"wheel", "odo", "gyro", "accel", "rpm", "fuel", "tyres", "cell", "cn0", "ignition", "hdop"}
MAX_VEHICLES = int(os.getenv("DETECTOR_MAX_VEHICLES", "5000"))
VEHICLE_IDLE_S = 1800      # a vehicle silent this long may be evicted when the table is full
VID_RE = re.compile(os.getenv("VEHICLE_ID_PATTERN", r"^[A-Za-z0-9_.:-]{1,32}$"))
MSG_ID_MAX = 128


# ---------------------------------------------------------------- geo

def haversine(lat1, lon1, lat2, lon2):
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * EARTH_R * math.asin(math.sqrt(min(1.0, a)))


def project(lat, lon, bearing_deg, dist_m):
    """Move dist_m metres from (lat, lon) along bearing_deg (flat-earth, fine for <10 km)."""
    b = math.radians(bearing_deg)
    dlat = dist_m * math.cos(b) / EARTH_R
    dlon = dist_m * math.sin(b) / (EARTH_R * math.cos(math.radians(lat)))
    return lat + math.degrees(dlat), lon + math.degrees(dlon)


def load_towers(path):
    towers = {}
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            # coverage circle scales with the tower's own transmit power (radio.py)
            towers[row["tower_id"]] = (float(row["lat"]), float(row["lon"]),
                                       float(row["range_m"]) * range_scale(row["tower_id"]))
    return towers


# ---------------------------------------------------------------- validation

def _num(x, lo=None, hi=None):
    if isinstance(x, bool) or not isinstance(x, (int, float)):
        return False
    if isinstance(x, int) and abs(x) > 10 ** 15:     # float(10**400) would raise
        return False
    if not math.isfinite(x):
        return False
    if lo is not None and x < lo:
        return False
    if hi is not None and x > hi:
        return False
    return True


def parse_absent(text):
    """'tyres, rpm,fuel' -> frozenset of known sensor names (unknown names are ignored)."""
    if not text:
        return frozenset()
    if isinstance(text, (set, frozenset, list, tuple)):
        items = text
    else:
        items = str(text).replace(";", ",").split(",")
    return frozenset(x.strip().lower() for x in items if x.strip().lower() in SENSOR_NAMES)


def validate(msg, absent=frozenset()):
    """Return a list of data-quality problems ([] = usable). Sensors in `absent` (the fleet's profile:
    the vehicle does not have them) are not required; if present anyway they are still range-checked."""
    p = []
    ts = msg.get("ts")
    if not (isinstance(ts, int) and not isinstance(ts, bool)):
        p.append("ts_missing_or_not_int")
    elif not 0 < ts < TS_MAX_MS:
        p.append("ts_out_of_range")
    if "msg_id" in msg and not isinstance(msg["msg_id"], str):
        p.append("msg_id_invalid")
    seq = msg.get("seq")
    if seq is not None and (not _num(seq, 0) or isinstance(seq, float)):
        p.append("seq_invalid")
    cell = msg.get("cell")
    if cell is not None and (not isinstance(cell, dict) or
                             ("tower_id" in cell and not isinstance(cell["tower_id"], str))):
        p.append("cell_invalid")
    gps = msg.get("gps")
    if not isinstance(gps, dict):
        p.append("gps_missing")
    elif not isinstance(gps.get("fix"), bool):
        p.append("gps_fix_invalid")
    elif gps.get("fix") is True:
        if not _num(gps.get("lat"), -90, 90) or not _num(gps.get("lon"), -180, 180):
            p.append("gps_position_invalid")
        if not _num(gps.get("speed_kmh"), 0, 400):
            p.append("gps_speed_invalid")
        if not _num(gps.get("heading_deg"), 0, 360):
            p.append("gps_heading_invalid")
        if gps.get("alt_m") is not None and not _num(gps.get("alt_m"), -500, 9000):
            p.append("gps_altitude_invalid")
        if gps.get("cn0_dbhz") is not None and not _num(gps.get("cn0_dbhz"), 0, 80):
            p.append("gps_signal_invalid")
        if gps.get("hdop") is not None and not _num(gps.get("hdop"), 0, 100):
            p.append("gps_signal_invalid")
        sats = gps.get("sats")
        if sats is not None and (isinstance(sats, bool) or not isinstance(sats, int) or not 0 <= sats <= 80):
            p.append("gps_signal_invalid")
    can = msg.get("can")
    can_needed = not {"wheel", "odo", "rpm"} <= absent
    if not isinstance(can, dict):
        if can_needed or can is not None:
            p.append("can_missing")
        can = None
    if isinstance(can, dict):
        if not ("wheel" in absent and can.get("wheel_speed_kmh") is None) and \
                not _num(can.get("wheel_speed_kmh"), 0, 400):
            p.append("wheel_speed_invalid")
        if not ("odo" in absent and can.get("odometer_km") is None) and \
                not _num(can.get("odometer_km"), 0, 10_000_000):
            p.append("odometer_invalid")
        if not ("rpm" in absent and can.get("rpm") is None) and not _num(can.get("rpm"), 0, 20000):
            p.append("rpm_invalid")
        if can.get("fuel_l") is not None and not _num(can.get("fuel_l"), 0, 2000):
            p.append("fuel_invalid")
        if "ignition" in can and not isinstance(can["ignition"], bool):
            p.append("ignition_invalid")
    imu = msg.get("imu")
    if "gyro" in absent and imu is None:
        pass
    elif not isinstance(imu, dict) or not ((("gyro" in absent) and imu.get("yaw_rate_dps") is None)
                                           or _num(imu.get("yaw_rate_dps"), -720, 720)):
        p.append("imu_missing_or_invalid")
    elif imu.get("accel_long_ms2") is not None and not _num(imu.get("accel_long_ms2"), -100, 100):
        p.append("imu_missing_or_invalid")
    gps_d = msg.get("gps") if isinstance(msg.get("gps"), dict) else {}
    if gps_d.get("agc_db") is not None and not _num(gps_d.get("agc_db"), -100, 100):
        p.append("gps_signal_invalid")
    for key in ("agc", "const", "solutions"):
        v = gps_d.get(key)
        if v is not None and (not isinstance(v, dict) or len(v) > 16):
            p.append("gps_signal_invalid")
    net = msg.get("net")
    if net is not None and (not isinstance(net, dict) or not _num(net.get("lat"), -90, 90)
                            or not _num(net.get("lon"), -180, 180)
                            or (net.get("acc_m") is not None and not _num(net.get("acc_m"), 0, 1e6))):
        p.append("net_invalid")
    if isinstance(cell, dict):
        if cell.get("rssi_dbm") is not None and not _num(cell.get("rssi_dbm"), -160, 0):
            p.append("cell_invalid")
        nb = cell.get("neighbors")
        if nb is not None and (not isinstance(nb, list) or len(nb) > 16):
            p.append("cell_invalid")
    tyres = msg.get("tyres_psi")
    if "tyres" in absent and tyres is None:
        pass
    elif not (isinstance(tyres, list) and len(tyres) == 4 and all(_num(t, 5, 80) for t in tyres)):
        p.append("tyres_invalid")
    # a missing cell block is NOT a data-quality alert: it only lowers confidence
    return p


# ---------------------------------------------------------------- state

class VehicleState:
    def __init__(self, vid, now):
        self.vid = vid
        self.route_id = None
        self.first_seen = now
        self.last_now = None
        self.hist = deque()               # (now, lat, lon, odo_m, psi_after_deg, dpsi_deg)
        self.psi = None                   # trusted heading: IMU-integrated, GPS-corrected when clean
        self.suspicious_until = 0.0
        self.recover_until = 0.0          # after a receiver fault, the snap-back is not a jump
        self.psi_resync = False           # re-anchor trusted heading from GPS after a data gap
        self.fixes_since_gap = 0          # GPS heading is only fresh after a few consecutive fixes
        self.straight_n = 0               # consecutive straight-driving fixes (heading seed gate)
        self.period = 1.0                 # learned message interval (s), used when the clock is suspect
        self.last_seq_adv = None
        self.resync_ok = 0
        self.prev_gps_heading = None
        self.dt = 1.0
        self.last_dpsi = 0.0
        self.last_yaw_raw = 0.0           # gyro yaw rate as reported (deg/s), before bias removal
        self.gyro_bias = 0.0              # learned gyro zero offset (deg/s), clamped
        self.gyro_applied = 0.0           # the part of it used in heading integration (dead zone, warm-up)
        self.gyro_bias_n = 0              # chunks learned from
        self.gyro_bias_s = 0.0            # straight seconds learned from
        self.gyro_chunk = {"span": 0.0, "gyro": 0.0, "gps": 0.0}   # accepted pairs in progress
        self.gyro_prev_clean = False      # the previous message was clean straight driving
        self.gyro_prev_now = None
        self.last_ts_adv = None
        self.fix_hist = deque(maxlen=10)  # (lat, lon, odo_m) for frozen-receiver check
        self.offroad_n = 0
        self.alt_n = 0
        self.stop_fixes = []              # (t, lat, lon) while wheels+IMU say stationary
        self.creep_hold_until = 0.0
        self.creep_n = 0
        self.sprt = 0.0
        self.degraded_until = 0.0
        self.sats_hist = deque(maxlen=60)
        self.prev_fix = None              # (now, lat, lon, odo_m)
        self.speed_flags = deque(maxlen=8)
        self.dr_flags = deque(maxlen=3)
        self.cn0 = deque(maxlen=15)
        self.sats = deque(maxlen=15)
        self.clock_base = None
        self.clock_flags = deque(maxlen=5)
        self.last_ts = None
        self.no_fix = 0
        self.heat = 0.0
        self.tyre_cold = None
        self.tyre_prev = None
        self.tyre_low = [0, 0, 0, 0]
        self.jump_until = 0.0
        self.active = {}                  # label -> episode dict
        self.last_signals = {}
        self.last_seq = None              # per-vehicle message counter (Kafka key = vehicle_id keeps order)
        self.catching_up = False          # draining a store-and-forward backlog
        self.last_lag_ms = 0.0
        self.last_arrival = None
        self.late = False
        self.last_odo_km = None
        self.cn0_good = None              # car's own clean-signal C/N0 level (EMA)
        self.degraded_log = deque()       # (t) seconds spent with checks suppressed
        self.degraded_unverified = False
        self.mp_like = False
        self.mp_until = 0.0
        self.claim_unv_n = 0
        self.prev_fix_good = True
        self.attack_recent_until = 0.0
        self.receiver_fault_until = 0.0
        self.tower_n = 0
        self.sig_bad = set()
        self.sig_replayed = False
        self.sig_ctr = None
        self.excluded = set()
        self.maint = None
        self.ledger = None
        self.audit_until = 0.0
        self.audit_strength = 0.0
        self.audit_can_until = 0.0
        self.challenge_requested = False
        self.engine_flags = deque(maxlen=8)
        self.fuel_hist = deque()          # (t, fuel_l, odo_m)
        self.osnma_auth_n = 0
        self.osnma_lost_n = 0
        self.osnma = None
        self.health = 1.0                 # per-car sensor health (1 = healthy)
        self.challenge_fail_until = 0.0
        self.challenge_disagree_until = 0.0
        self.last_seen = now
        self.odo_rollback_until = 0.0
        self.odo_rollback_km = 0.0
        self.alt_far_n = 0
        self.last_wheel_kmh = 0.0
        self.fuel_low = None
        self.stop_since = None
        self.fuel_rise_until = 0.0
        self.last_reading = None
        self.recent_yaw = deque(maxlen=5)
        self.tyre_jump_until = 0.0
        self.cell_err = deque(maxlen=CELL_RSSI_WIN)
        self.challenge_noresp_until = 0.0
        self.challenge_state = None       # last challenge: verifying / passed / failed / ...
        # Round 5
        self.agc_base = None              # car's own AGC level (band-differential when L5 is reported)
        self.agc_n = 0
        self.agc_bad = 0
        self.agc_until = 0.0
        self.agc_drop = None
        self.const_base = {}              # constellation -> usual number of satellites used in the fix
        self.const_n = 0
        self.const_bad = 0
        self.const_until = 0.0
        self.const_lost = []
        self.sol_typ = {}                 # solution name -> usual separation from the primary fix (m)
        self.sol_bad = {}
        self.net_last_ts = None
        self.net_last_pos = None
        self.net_win = deque(maxlen=NET_WIN)   # (far?) for the last distinct network positions
        self.net_bad = 0
        self.net_until = 0.0
        self.net_dist = None


class Detector:
    def __init__(self, towers, log=print, roads=None, dem=None, structures=None,
                 emit_trusted=False, emit_quarantine=False, challenges=None, auth=None, auditor=None,
                 absent=None):
        """emit_trusted: also emit a 'trusted_location' event per fix (position + trust level) for
        other apps. emit_quarantine: also emit 'quarantine' events wrapping raw telemetry from cars
        under suspicion or failing validation. challenges: a challenge.ChallengeManager or None."""
        self.towers = towers
        self.emit_trusted = emit_trusted
        self.emit_quarantine = emit_quarantine
        self.challenges = challenges
        self.auth = auth                      # sensors.SensorAuth or None (unsigned fleet)
        self.auditor = auditor                # audit.TripAuditor or None
        self.maint = Maintenance()
        # sensors this fleet's vehicles do not have (server-side profile, ABSENT_SENSORS); never read from
        # the message, so an attacker cannot switch a check off by claiming a sensor is missing
        self.absent = parse_absent(absent)
        self.structures = structures  # world.RoadIndex of bridge/tunnel ways, or None
        self.roads = roads            # world.RoadIndex or None
        self.dem = dem                # world.Dem or None
        self.log = log
        self.vehicles = {}
        self.seen = OrderedDict()
        self.stats = {"in": 0, "telemetry": 0, "duplicates": 0, "invalid": 0,
                      "alerts": 0, "forwarded": 0, "ignored": 0, "resets": 0,
                      "errors": 0, "late": 0}

    # -- public -------------------------------------------------------------
    def process(self, msg, now):
        """Never raises: one bad message must not stop the service."""
        try:
            return self._process(msg, now)
        except Exception as exc:                      # noqa: BLE001 - last line of defence
            self.stats["errors"] += 1
            n = self.stats["errors"]
            if n <= 5 or n % 100 == 0:
                vid = msg.get("vehicle_id") if isinstance(msg, dict) else None
                self.log(f"[detector] error #{n} on message from {vid!r}: {type(exc).__name__}: {exc}")
            return []

    def _process(self, msg, now):
        self.stats["in"] += 1
        if not isinstance(msg, dict):
            self.stats["ignored"] += 1
            return []
        mtype = msg.get("type")
        if mtype == "ground_truth":                  # demo only (judge trip): pass through, labelled
            self.stats["forwarded"] += 1
            return [msg]
        if mtype == "audit_request":
            st = self.vehicles.get(msg.get("vehicle_id")) if isinstance(msg.get("vehicle_id"), str) else None
            if st is not None and self.auditor is not None:
                self.auditor.request(st)
            return []
        if mtype == "challenge_response":
            if self.challenges is None:
                self.stats["forwarded"] += 1
                return [msg]
            return self.challenges.on_response(self, msg, now)
        if mtype != "telemetry":
            self.stats["ignored"] += 1
            return []
        vid = msg.get("vehicle_id")
        if not isinstance(vid, str) or not VID_RE.match(vid):
            self.stats["ignored"] += 1                # bad / oversized / unexpected ids never get state
            self.stats["bad_vehicle_id"] = self.stats.get("bad_vehicle_id", 0) + 1
            return []
        self.stats["telemetry"] += 1

        st = self.vehicles.get(vid)
        if st is None:
            if len(self.vehicles) >= MAX_VEHICLES and not self._evict_idle(now):
                self.stats["vehicle_table_full"] = self.stats.get("vehicle_table_full", 0) + 1
                return []                             # flood of new ids: refuse, don't grow without bound
            st = self.vehicles[vid] = VehicleState(vid, now)
            self.log(f"[detector] cold start for {vid}: warm-up {WARMUP_S}s, reduced confidence")
        if isinstance(msg.get("route_id"), str):
            st.route_id = msg["route_id"]

        out = []
        mid = msg.get("msg_id")
        if isinstance(mid, str) and len(mid) > MSG_ID_MAX:
            mid = "h:" + hashlib.sha256(mid.encode("utf-8", "replace")).hexdigest()   # bounded memory
        if isinstance(mid, str):
            if mid in self.seen:
                self.stats["duplicates"] += 1
                out += self._decide(st, now, {"duplicate_msg_id": 1.0}, dq=True, msg=msg)
                return out
            self.seen[mid] = None
            if len(self.seen) > DEDUP_CAPACITY:
                self.seen.popitem(last=False)

        reason = self._reset_reason(st, msg)
        if reason:
            st, ev = self._reset(st, msg, now, reason)
            out.append(ev)
        seq = msg.get("seq")
        if isinstance(seq, int) and not isinstance(seq, bool):
            st.last_seq = seq
        can = msg.get("can") if isinstance(msg.get("can"), dict) else {}
        st.last_seen = now
        if _num(can.get("odometer_km"), 0):
            odo_km = float(can["odometer_km"])
            if st.last_odo_km is not None and odo_km < st.last_odo_km - ODO_BACKWARDS_KM and not reason:
                st.odo_rollback_until = now + ODO_ROLLBACK_HOLD_S
                st.odo_rollback_km = round(st.last_odo_km - odo_km, 3)
                st.prev_fix = None                    # odometer deltas across the step are meaningless
                self.maint.exclude_signed(st, {"odo"}, now, hold=ODO_ROLLBACK_HOLD_S)
            st.last_odo_km = odo_km

        now = self._effective_now(st, msg, now)       # late (buffered) messages run on device time
        self._advance(st, msg, now)                   # time step + IMU heading, even for bad messages
        problems = validate(msg, self.absent)
        st.sig_bad = set()
        if not problems and self.auth is not None and self.auth.enabled:
            status, bad, replayed = self.auth.verify(st, msg)
            if status == "missing":
                problems = ["sensor_signature_missing"]
            elif status == "bad":
                st.sig_bad = bad
                st.sig_replayed = replayed
                self.maint.exclude_signed(st, bad, now)
        st.health += (0.05 * (0.0 - st.health)) if problems else (0.01 * (1.0 - st.health))
        if problems:
            if self.emit_quarantine:
                out.append(self._quarantine(st, msg, now, "failed validation: " + ", ".join(problems[:4])))
            st.psi_resync = True
            st.fixes_since_gap = 0
            self.stats["invalid"] += 1
            st.hist.clear()                           # gap in usable data: restart dead reckoning
            st.dr_flags.clear()
            st.prev_fix = None
            out += self._decide(st, now, {p: 1.0 for p in problems}, dq=True, msg=msg)
            return out

        signals = self._check(st, msg, now)
        out += self._decide(st, now, signals, dq=False, msg=msg)
        tsig = signals
        if "gnss_interference" in signals or "constellation_split" in signals:
            # lost / frozen fix explained by RF interference: Security handles it, not a repair ticket
            tsig = {k: v for k, v in signals.items() if k not in ("gps_dropout", "gps_frozen")}
        out += self.maint.tickets(st, tsig, now)
        if "sensor_fault" in st.active:
            st.health += 0.02 * (0.5 - st.health)        # a car with a faulty sensor is less healthy
        state = self._vehicle_state(st, msg, now, signals)
        out.append(state)
        if self.auditor is not None:
            out += self.auditor.update(self, st, msg, now, signals)
        if self.emit_trusted:
            out.append(self._trusted(st, state))
        if self.emit_quarantine and "suspected_attack" in st.active:
            out.append(self._quarantine(st, msg, now, "vehicle under suspected attack"))
        if self.challenges is not None:
            out += self.challenges.tick(self, st, msg, now, signals)
        return out

    # -- late delivery --------------------------------------------------------
    def _effective_now(self, st, msg, now):
        """A message that arrives late because the unit was buffering (coverage gap) is checked
        at the time it was recorded, using the learned device-to-server clock offset, and is not
        used to judge the clock. Late means: well behind the offset AND either arriving after a
        silence or in a burst that is draining (lag falling fast). A spoofed clock that is
        simply behind keeps a constant lag at a normal arrival rate, so it is still flagged."""
        arrival_gap = (now - st.last_arrival) if st.last_arrival is not None else None
        st.last_arrival = now
        st.late = False
        ts = msg.get("ts")
        if st.clock_base is None or not _num(ts, 1, TS_MAX_MS) or isinstance(ts, float):
            st.catching_up = False
            return now
        lag = now * 1000.0 - (ts - st.clock_base)
        prev_lag, st.last_lag_ms = st.last_lag_ms, lag
        if lag > LATE_MS:
            after_silence = arrival_gap is not None and arrival_gap * 1000.0 >= lag - 2000.0
            draining = st.catching_up and lag < prev_lag - 200.0
            burst = arrival_gap is not None and arrival_gap < 0.3 and lag < prev_lag - 200.0
            if after_silence or draining or burst:
                st.catching_up = True
                st.late = True
                self.stats["late"] += 1
                eff = (ts - st.clock_base) / 1000.0
                if st.last_now is not None:
                    eff = max(eff, st.last_now + 0.05)    # never run time backwards
                return eff
        st.catching_up = False                         # on time (or a clock that is simply off)
        return now

    # -- device reset ---------------------------------------------------------
    def _evict_idle(self, now):
        """Table full: drop the longest-silent vehicle if it has been quiet for VEHICLE_IDLE_S."""
        vid, st = min(self.vehicles.items(), key=lambda kv: getattr(kv[1], "last_seen", 0.0))
        if now - getattr(st, "last_seen", 0.0) < VEHICLE_IDLE_S:
            return False
        del self.vehicles[vid]
        if self.challenges is not None:
            self.challenges.cars.pop(vid, None)
        self.stats["evicted"] = self.stats.get("evicted", 0) + 1
        return True

    @staticmethod
    def _reset_reason(st, msg):
        """Telematics unit (or simulator) restarted: its counters went backwards."""
        seq = msg.get("seq")
        if (isinstance(seq, int) and not isinstance(seq, bool) and st.last_seq is not None
                and seq < st.last_seq):
            return "seq_restart"
        # An odometer going backwards is NOT treated as a reboot any more: the odometer lives in the car
        # and survives telematics restarts, and treating it as a reset let an attacker wipe the car's
        # history just by rolling the odometer back. It is flagged as odometer_rollback instead.
        return None

    def _reset(self, old, msg, now, reason):
        """Start the vehicle from a clean state. Baselines learned before the reset (tyres, clock
        offset, heading, dead-reckoning history, stop fits) belong to the old session and would
        raise false alerts. Open alerts are carried over so they close through the normal
        lifecycle (a 'cleared' message) instead of vanishing. A reset while the car was under
        suspicion is reported as suspicious: rebooting must not be a way to wipe evidence."""
        st = VehicleState(old.vid, now)
        st.route_id = old.route_id
        st.active = old.active
        # SecOC freshness counters are persisted by the sensors across telematics restarts; keeping the
        # last accepted counter means a replayed old message (whose old seq LOOKS like a reboot) still
        # fails its freshness check instead of being accepted into a wiped state
        st.sig_ctr = getattr(old, "sig_ctr", None)
        suspicious = "suspected_attack" in old.active or now < old.suspicious_until
        if suspicious:
            st.suspicious_until = now + SUSPICION_HOLD_S   # GPS heading must not steer the new state
        self.vehicles[old.vid] = st
        self.stats["resets"] += 1
        self.log(f"[detector] {old.vid} device reset ({reason}): state rebuilt, warm-up {WARMUP_S}s"
                 f"{' - SUSPICIOUS (car was under suspicion)' if suspicious else ''}")
        can = msg.get("can") if isinstance(msg.get("can"), dict) else {}
        return st, {
            "msg_id": str(uuid.uuid4()),
            "type": "device_reset",
            "source": "shadowcheck-detector",
            "vehicle_id": old.vid,
            "route_id": old.route_id,
            "ts": int(now * 1000),
            "reason": reason,
            "previous_seq": old.last_seq,
            "seq": msg.get("seq"),
            "previous_odometer_km": old.last_odo_km,
            "odometer_km": can.get("odometer_km"),
            "suspicious": suspicious,
            "open_alerts": sorted(old.active),
        }

    # -- checks -------------------------------------------------------------
    def _check(self, st, msg, now):
        sig = {}
        ab = self.absent
        gps = msg["gps"]
        can = msg.get("can") if isinstance(msg.get("can"), dict) else {}
        if "hdop" in ab and gps.get("hdop") is None:
            gps = dict(gps, hdop=1.0)        # receiver gives no HDOP: judge every fix as nominal, not degraded
        wheel_kmh = float(can["wheel_speed_kmh"]) if _num(can.get("wheel_speed_kmh")) else 0.0
        odo_m = float(can["odometer_km"]) * 1000.0 if _num(can.get("odometer_km")) else 0.0
        dt = st.dt
        warm = (now - st.first_seen) >= WARMUP_S

        # maintenance first: a broken sensor must not feed the security checks below
        fix = gps.get("fix") is True
        g_hdg = float(gps["heading_deg"]) if fix else None
        h_step = (abs(((g_hdg - st.prev_gps_heading + 540.0) % 360.0) - 180.0)
                  if fix and st.prev_gps_heading is not None else None)
        gps_trusted = (fix and now >= st.suspicious_until and not st.active
                       and not st.last_signals.get("gps_degraded") and _num(gps.get("hdop"), 0, DEGRADED_HDOP))
        h_rate = None
        if h_step is not None:
            signed = ((g_hdg - st.prev_gps_heading + 540.0) % 360.0) - 180.0
            h_rate = signed / max(dt, 0.05)
        sig.update(self.maint.check(st, msg, now, gps_trusted, h_rate,
                                    float(gps["speed_kmh"]) if fix else 0.0, absent=ab))
        if st.sig_bad:
            sig["sensor_tampered"] = 1.0
        if now < st.odo_rollback_until:
            sig["odometer_rollback"] = 1.0
        if now < st.tyre_jump_until:
            sig["tyre_reading_jump"] = 1.0
        excl = self.maint.excluded(st, now) | (ab & {"wheel", "odo", "gyro", "tyres", "fuel", "rpm"})
        st.excluded = excl - ab                       # report broken sensors, not missing ones
        no_wheel, no_odo, no_gyro = "wheel" in excl, "odo" in excl, "gyro" in excl
        rpm = float(can["rpm"]) if _num(can.get("rpm")) and "rpm" not in excl else None

        st.last_wheel_kmh = wheel_kmh if not no_wheel else 0.0
        imu = msg.get("imu") if isinstance(msg.get("imu"), dict) else {}
        yaw = imu.get("yaw_rate_dps")
        st.recent_yaw.append(float(yaw) if _num(yaw) else 0.0)
        st.last_reading = (now, wheel_kmh, odo_m / 1000.0 if odo_m is not None else None,
                           float(can["fuel_l"]) if _num(can.get("fuel_l")) else None,
                           list(msg["tyres_psi"]) if isinstance(msg.get("tyres_psi"), list) else None,
                           list(st.recent_yaw)[-5:])
        # tyre thermal model runs on wheel speed (truthful), independent of GPS
        target = 0.12 * (wheel_kmh / 120.0) ** 2
        if not no_wheel:
            st.heat += (target - st.heat) * dt / 600.0
        if not (no_wheel or "tyres" in excl):
            self._check_tyres(st, msg["tyres_psi"], sig)
        if not (no_odo or "fuel" in excl):
            self._check_fuel(st, can, odo_m, now, sig)

        # clock: message timestamp vs server receive time
        self._check_clock(st, msg["ts"], now, warm, sig)

        # GNSS-band RF power (AGC) - runs with or without a fix: a jammer usually takes the fix away
        self._check_agc(st, gps, now, sig)

        dpsi = st.last_dpsi
        if not gps.get("fix"):
            st.fixes_since_gap = 0
            st.gyro_prev_clean = False
            st.no_fix += 1
            st.recover_until = now + 15
            st.psi_resync = True
            st.prev_fix = None
            st.hist.clear()
            st.dr_flags.clear()
            if st.no_fix >= GPS_DROPOUT_N:
                sig["gps_dropout"] = 1.0
            return sig
        st.no_fix = 0

        lat, lon = float(gps["lat"]), float(gps["lon"])
        gps_kmh = float(gps["speed_kmh"])

        hdop_now = gps.get("hdop") if _num(gps.get("hdop")) else 99.0
        # degraded-signal context (multipath / urban canyon)
        sats_now = gps.get("sats") if isinstance(gps.get("sats"), int) else None
        if sats_now is not None:
            st.sats_hist.append(sats_now)
        # a canyon/multipath loss is SUDDEN (several satellites within seconds); satellites rising
        # and setting change the count slowly, which must not switch the dead-reckoning check off
        before = st.sats_hist[-1 - SAT_DROP_WINDOW] if len(st.sats_hist) > SAT_DROP_WINDOW else None
        sudden_drop = sats_now is not None and before is not None and before - sats_now >= DEGRADED_SAT_DROP
        cn0_now = float(gps["cn0_dbhz"]) if _num(gps.get("cn0_dbhz")) else None
        claim = hdop_now > DEGRADED_HDOP or sudden_drop
        st.degraded_unverified = False
        st.mp_like = False                # this fix looks like real multipath (claim + signal agree)
        if claim:
            recent = [c for c in list(st.cn0)[-3:]] + ([cn0_now] if cn0_now is not None else [])
            corroborated = False
            if len(recent) >= 3:
                m = sum(recent) / len(recent)
                sd = math.sqrt(sum((c - m) ** 2 for c in recent) / len(recent))
                dropped = st.cn0_good is not None and m <= st.cn0_good - DEGRADED_CN0_DROP
                corroborated = dropped or sd >= DEGRADED_CN0_NOISY
            if corroborated:
                st.mp_until = now + 30        # a canyon episode lasts tens of seconds
            while st.degraded_log and now - st.degraded_log[0] > DEGRADED_BUDGET_WIN_S:
                st.degraded_log.popleft()
            within_budget = len(st.degraded_log) * st.dt < DEGRADED_BUDGET_S
            if corroborated and within_budget:
                st.degraded_until = now + 30
            elif now >= st.degraded_until:
                st.degraded_unverified = True   # claimed but not backed by the signal: keep checking
        st.mp_like = now < st.mp_until
        # a claimed-but-unconfirmed bad signal: the first fix of a real canyon episode often looks
        # like this (C/N0 not down yet), a spoofer faking HDOP looks like this for ever
        st.claim_unv_n = st.claim_unv_n + 1 if (claim and not st.mp_like) else 0
        stop_usable = not st.mp_like and (not claim or st.claim_unv_n >= 3)
        degraded = now < st.degraded_until
        if degraded:
            st.degraded_log.append(now)
        elif cn0_now is not None and hdop_now <= DEGRADED_HDOP and not claim:
            st.cn0_good = cn0_now if st.cn0_good is None else st.cn0_good + 0.05 * (cn0_now - st.cn0_good)
        st.last_signals["gps_degraded"] = degraded
        st.last_signals["gps_degraded_unverified"] = st.degraded_unverified
        if degraded:
            st.hist.clear()               # don't let multipath fixes poison the dead-reckoning window
            st.dr_flags.clear()

        # 1. position jump: distance between fixes vs odometer distance
        if st.prev_fix and not no_odo:
            pt, plat, plon, podo = st.prev_fix
            el = now - pt
            d = haversine(plat, plon, lat, lon)
            excess = d - max(0.0, odo_m - podo)
            if 0 < el < 5 and excess > 40:
                good_signal = (_num(gps.get("hdop")) and gps["hdop"] <= DEGRADED_HDOP and now >= st.degraded_until
                               and st.prev_fix_good)     # the fix we jumped FROM must be clean too
                recovering = now < st.recover_until or "sensor_fault" in st.active   # receiver coming back
                if wheel_kmh < STOP_WHEEL_KMH and good_signal and not recovering:
                    st.creep_hold_until = now + 30         # standing car, clean signal, GPS jumped
                    st.stop_jump = True
                st.hist.clear()               # discontinuity: restart dead reckoning from here
                st.dr_flags.clear()
                st.stop_fixes = []            # a jump is not creep: restart the stop fit too
                st.creep_n = 0
                st.speed_flags.clear()
                st.last_signals["dr_residual_m"] = None
                st.fix_hist.clear()
                if excess > 150 and d / el * 3.6 > wheel_kmh + 40 and now >= st.recover_until:
                    st.jump_until = now + 30
        if now < st.jump_until:
            sig["position_jump"] = 1.0
        st.prev_fix = (now, lat, lon, odo_m)
        st.prev_fix_good = not claim and not st.mp_like

        # 2. trusted heading: IMU-integrated (above); GPS heading corrects it slowly, only while
        #    moving and nothing is suspicious (a spoofer must not be able to steer it)
        gps_heading = float(gps["heading_deg"])
        st.fixes_since_gap += 1
        moving = wheel_kmh > 10.0 and st.fixes_since_gap >= 3
        signed_step = (((gps_heading - st.prev_gps_heading + 540.0) % 360.0) - 180.0
                       if st.prev_gps_heading is not None else None)
        hdg_step = abs(signed_step) if signed_step is not None else 999.0
        st.prev_gps_heading = gps_heading
        straight = moving and abs(dpsi) / max(dt, 0.05) < SEED_MAX_YAW_DPS and hdg_step < SEED_MAX_HDG_STEP
        # per-car gyro bias. A fix-pair is accepted only when both of its fixes are clean straight driving
        # and they are consecutive messages. Accepted pairs are summed: the mean gyro error is
        # (sum of gyro*dt - sum of GPS heading steps) / sum of dt, and GNSS noise averages out. A single
        # bad fix costs only the pairs it touches, never the whole stretch. Only clean, unsuspicious,
        # unflagged driving counts, so a spoofer cannot steer the bias and a broken gyro cannot be absorbed.
        learn = (straight and signed_step is not None and abs(st.last_yaw_raw) < SEED_MAX_YAW_DPS
                 and wheel_kmh > 20.0 and now >= st.suspicious_until
                 and not st.last_signals.get("gps_degraded")
                 and "gyro" not in self.maint.excluded(st, now))
        pair = (learn and st.gyro_prev_clean and st.gyro_prev_now is not None
                and abs((now - st.gyro_prev_now) - dt) < 0.3)
        if pair:
            ch = st.gyro_chunk
            ch["span"] += dt
            ch["gyro"] += st.last_yaw_raw * dt
            ch["gps"] += signed_step
            if ch["span"] >= GYRO_CHUNK_S:
                self._close_gyro_chunk(st)
        st.gyro_prev_clean = learn
        st.gyro_prev_now = now
        st.straight_n = st.straight_n + 1 if straight else 0
        if st.psi is None or (st.psi_resync and moving and now >= st.suspicious_until):
            if st.straight_n >= SEED_STRAIGHT_N:
                st.psi = gps_heading
                st.psi_resync = False
                st.hist.clear()           # history so far used the unconfirmed heading
                st.dr_flags.clear()
            elif st.psi is not None and moving:
                # winding road: no straight stretch to seed from, so pull towards GPS quickly
                err = ((gps_heading - st.psi + 540.0) % 360.0) - 180.0
                st.psi = (st.psi + min(1.0, RESYNC_GAIN * dt) * err) % 360.0
                st.resync_ok = st.resync_ok + 1 if abs(err) < RESYNC_OK_DEG else 0
                if st.resync_ok >= RESYNC_OK_N:
                    st.psi_resync = False
                    st.resync_ok = 0
                    st.hist.clear()
                    st.dr_flags.clear()
        else:
            if moving and now >= st.suspicious_until:
                err = ((gps_heading - st.psi + 540.0) % 360.0) - 180.0
                st.psi = (st.psi + HEADING_GAIN * dt * err) % 360.0

        # 3. frozen receiver: GPS position static while the odometer says we moved
        st.fix_hist.append((lat, lon, odo_m))
        if len(st.fix_hist) == st.fix_hist.maxlen:
            la0, lo0, od0 = st.fix_hist[0]
            spread = max(haversine(la0, lo0, la, lo) for la, lo, _ in st.fix_hist)
            if spread < 10.0 and odo_m - od0 > 60.0:
                sig["gps_frozen"] = 1.0
                st.recover_until = now + 15

        # 4. dead reckoning: odometer distance + trusted heading vs GPS track
        if no_odo or no_gyro:                         # no dead reckoning on a broken odometer / gyro
            st.hist.clear()
            st.dr_flags.clear()
            st.psi_resync = st.psi_resync or no_gyro
        elif st.psi is not None and not st.psi_resync:  # no dead reckoning on an unconfirmed heading
            st.hist.append((now, lat, lon, odo_m, st.psi, dpsi))
        while st.hist and now - st.hist[0][0] > DR_WINDOW_S:
            st.hist.popleft()
        res = self._dr_residual(st)
        if res is not None:
            residual, tol = res
            st.dr_flags.append(residual > tol)
            if len(st.dr_flags) == 3 and all(st.dr_flags):
                sig["dr_residual"] = min(1.0, 0.5 + (residual - tol) / max(tol, 1.0))
            sig_res = round(residual, 1)
            st.last_signals["dr_residual_m"] = sig_res

        # 5a. stationary check: GPS creeping while the car is physically still
        accel = imu.get("accel_long_ms2") if _num(imu.get("accel_long_ms2")) else 0.0
        yaw = float(imu["yaw_rate_dps"]) if _num(imu.get("yaw_rate_dps")) else 0.0
        hdop = gps.get("hdop") if _num(gps.get("hdop")) else 99.0
        engine_idle = rpm is None or rpm < ENGINE_IDLE_RPM   # a stopped car idles
        if not no_wheel and wheel_kmh < STOP_WHEEL_KMH and abs(accel) < 0.3 and abs(yaw) < 1.0 and engine_idle:
            if not degraded and stop_usable:
                s_ms = gps_kmh / 3.6
                f1 = math.exp(-((s_ms - SPRT_MU1) ** 2) / (2 * SPRT_SIGMA ** 2))
                f0 = 2.0 * math.exp(-(s_ms ** 2) / (2 * SPRT_SIGMA ** 2))
                st.sprt += math.log(max(f1, 1e-300) / max(f0, 1e-300))
                if st.sprt >= SPRT_ACCEPT_H1:
                    st.creep_hold_until = now + 30
                    st.sprt = 0.0
                elif st.sprt <= SPRT_ACCEPT_H0:
                    st.sprt = 0.0
            # a high HDOP only excludes the fix when the signal backs it up (C3: HDOP is spoofable)
            st.stop_fixes.append((now, lat, lon, min(hdop, CREEP_MAX_HDOP) if stop_usable else 99.0))
            if len(st.stop_fixes) > 120:
                st.stop_fixes.pop(0)
            creep = self._creep(st.stop_fixes)
            if creep is not None:
                speed, disp, tstat = creep
                st.last_signals["creep_ms"] = round(speed, 3)
                ok = speed > CREEP_MIN_MS and disp > CREEP_MIN_M and tstat > CREEP_T_STAT
                st.creep_n = st.creep_n + 1 if ok else 0
                if st.creep_n >= CREEP_CONFIRM_N:
                    st.creep_hold_until = now + 30
        else:
            st.stop_fixes = []
            st.creep_n = 0
            st.sprt = 0.0
        if now < st.creep_hold_until:
            if getattr(st, "stop_jump", False):
                sig["jump_while_stopped"] = 1.0
            else:
                sig["creep_while_stopped"] = 1.0
        else:
            st.stop_jump = False

        # 5b. GPS speed vs CAN wheel speed
        diff = abs(gps_kmh - wheel_kmh)
        st.speed_flags.append(not no_wheel and diff > max(10.0, 0.2 * wheel_kmh))
        if sum(st.speed_flags) >= 5:
            sig["speed_mismatch"] = min(1.0, diff / 30.0)

        # 6. serving cell tower vs reported position
        cell = msg.get("cell") if isinstance(msg.get("cell"), dict) else {}
        tid = cell.get("tower_id")
        tower = self.towers.get(tid) if isinstance(tid, str) else None
        st.last_signals["tower_known"] = tower is not None
        if tower:
            tlat, tlon, trange = tower
            dist = haversine(lat, lon, tlat, tlon)
            # coverage circle for this tower's power; cars hang on to a cell past the equal-signal
            # line (handover hysteresis, fading), so judge against the full radius, 3 fixes in a row
            limit = trange * TOWER_RANGE_FACTOR
            st.last_signals["tower_dist_m"] = round(dist)
            st.tower_n = st.tower_n + 1 if dist > limit else 0
            if st.tower_n >= 3:
                sig["tower_mismatch"] = min(1.0, 0.6 + (dist / limit - 1.0))
            # signal strength says how far the serving tower is; GPS says too. One of them lies when the
            # running mean of the log-distance error stays beyond 10 dB (~6 sigma of the window mean).
            rssi = cell.get("rssi_dbm")
            if "suspected_attack" in st.active or now < st.attack_recent_until:
                st.cell_err.clear()                   # judged under the attack label; refill once clean
            elif _num(rssi) and -140.0 <= float(rssi) <= -20.0 and not degraded:
                e = 25.0 * math.log10(max(dist, 150.0) / max(rssi_to_m(float(rssi), tid), 150.0))
                st.cell_err.append(e)
                if len(st.cell_err) == CELL_RSSI_WIN:
                    m_e = sum(st.cell_err) / CELL_RSSI_WIN
                    st.last_signals["cell_err_db"] = round(m_e, 1)
                    if abs(m_e) > CELL_RSSI_TOL_DB:
                        sig["cell_signal_inconsistent"] = min(1.0, 0.5 + (abs(m_e) - CELL_RSSI_TOL_DB) / 10)

        # 7. map matching: real vehicles stay on roads (only judged while moving at speed)
        if self.roads is not None:
            d_road = self.roads.distance(lat, lon)
            st.last_signals["road_dist_m"] = round(d_road, 1)
            st.offroad_n = st.offroad_n + 1 if (d_road > OFF_ROAD_M and wheel_kmh > OFF_ROAD_MIN_KMH) else 0
            if st.offroad_n >= PERSIST_N:
                sig["off_road"] = min(1.0, 0.5 + (d_road - OFF_ROAD_M) / 150.0)

        # 8. terrain: reported altitude vs elevation model at the reported position
        alt = gps.get("alt_m")
        on_structure = self.structures is not None and self.structures.distance(lat, lon, 60.0) < STRUCTURE_M
        st.last_signals["on_structure"] = on_structure
        if on_structure:
            st.alt_n = 0                      # bridges/viaducts/tunnels: road is not at terrain height
        elif self.dem is not None and _num(alt):
            ground = self.dem.at(lat, lon)
            if ground is not None:
                d_alt = float(alt) - ground
                st.last_signals["alt_dev_m"] = round(d_alt, 1)
                st.alt_n = st.alt_n + 1 if abs(d_alt) > ALT_TOL_M else 0
                if st.alt_n >= PERSIST_N:
                    sig["altitude_mismatch"] = min(1.0, 0.5 + (abs(d_alt) - ALT_TOL_M) / 150.0)
                # map gaps explain tens of metres, never hundreds: with a good fix this is the GPS lying
                good = _num(gps.get("hdop")) and float(gps["hdop"]) < 2.0
                st.alt_far_n = st.alt_far_n + 1 if (abs(d_alt) > ALT_IMPOSSIBLE_M and good) else 0
                if st.alt_far_n >= 10:
                    sig["altitude_impossible"] = 1.0

        # 9. GNSS signal signature: spoofers are strong and unnaturally uniform
        cn0, sats = gps.get("cn0_dbhz"), gps.get("sats")
        if _num(cn0):
            st.cn0.append(float(cn0))
        if isinstance(sats, int):
            st.sats.append(sats)
        vals = list(st.cn0)
        if len(vals) >= 8:
            last8 = vals[-8:]
            mean8 = sum(last8) / 8.0
            std8 = math.sqrt(sum((c - mean8) ** 2 for c in last8) / 8.0)
            flat_sats = len(st.sats) >= 8 and len(set(list(st.sats)[-8:])) == 1
            if mean8 > 46.5 and std8 < 0.8:
                sig["gnss_anomaly"] = 0.8 if flat_sats else 0.6
            else:
                # fast path: a sudden step up to a strong, flat signal (spoofer taking over)
                last4, prior = vals[-4:], vals[:-4]
                mean4 = sum(last4) / 4.0
                std4 = math.sqrt(sum((c - mean4) ** 2 for c in last4) / 4.0)
                if mean4 > 46.5 and std4 < 0.8 and mean4 - min(prior) > 5.0:
                    sig["gnss_anomaly"] = 0.6
        # 10. engine vs GPS: wheels still and engine idling (or ignition off) while GPS moves
        ignition_off = can.get("ignition") is False
        idle = ignition_off or (rpm is not None and rpm < ENGINE_IDLE_RPM)
        st.engine_flags.append(idle and not no_wheel and wheel_kmh < 2.0 and gps_kmh > ENGINE_GPS_KMH)
        if sum(st.engine_flags) >= 5:
            sig["engine_vs_gps"] = 1.0

        # 11. Galileo OSNMA: a receiver that normally authenticates and stops doing so
        osnma = gps.get("osnma") if isinstance(gps.get("osnma"), str) else None
        st.osnma = osnma
        if osnma == "authenticated":
            st.osnma_auth_n = min(st.osnma_auth_n + 1, 10_000)
            st.osnma_lost_n = 0
        elif osnma is not None and osnma != "not_supported" and st.osnma_auth_n >= OSNMA_SEEN_N:
            st.osnma_lost_n = st.osnma_lost_n + 1 if not degraded else 0
            if st.osnma_lost_n >= OSNMA_LOST_N:
                sig["osnma_lost"] = 1.0

        # 14. cross-constellation / cross-receiver consistency
        self._check_constellations(st, gps, lat, lon, now, sig)
        # 15. network position (cell / Wi-Fi), independent of GNSS
        self._check_network(st, msg, lat, lon, now, sig)

        # 12. trip audit verdicts (set by the auditor; GPS evidence is confirmed by a challenge)
        if now < st.audit_until:
            sig["audit_gps_inconsistent"] = st.audit_strength
        if now < st.audit_can_until:
            sig["can_inconsistent"] = 1.0

        # 13. challenge-response verdicts (set by the challenge manager)
        if now < st.challenge_fail_until:
            sig["challenge_failed"] = 1.0
        elif now < st.challenge_disagree_until:
            sig["challenge_disagrees"] = 1.0
        elif now < st.challenge_noresp_until:
            sig["challenge_unanswered"] = 1.0
        # the user's rule: an audit's GPS finding becomes an alert only once a challenge backs it up
        # ("far" audits only: an audit in the evidence band just asks for the challenge)
        if sig.get("audit_gps_inconsistent", 0) >= 1.0 and ("challenge_failed" in sig or "challenge_disagrees" in sig):
            sig["audit_confirmed"] = 1.0

        # freeze GPS heading correction while anything independent of the heading looks wrong.
        # dr_residual is excluded: it is computed FROM the heading, so letting it freeze the
        # correction locks in a small heading error after sharp turns and feeds on itself.
        if any(k in sig for k in SUSPICION_TRIGGERS):
            st.suspicious_until = now + SUSPICION_HOLD_S
        return sig

    # -- Round 5 checks -------------------------------------------------------
    def _close_gyro_chunk(self, st):
        """Fold one chunk of accepted straight fix-pairs into the learned gyro bias."""
        ch = st.gyro_chunk
        st.gyro_chunk = {"span": 0.0, "gyro": 0.0, "gps": 0.0}
        if ch["span"] <= 0.0:
            return
        sample = (ch["gyro"] - ch["gps"]) / ch["span"]
        st.gyro_bias_n += 1
        st.gyro_bias_s += ch["span"]
        alpha = max(1.0 / (st.gyro_bias_n + 1), GYRO_BIAS_ALPHA)
        st.gyro_bias = max(-GYRO_BIAS_MAX, min(GYRO_BIAS_MAX, st.gyro_bias + alpha * (sample - st.gyro_bias)))
        applied = st.gyro_bias_s >= GYRO_BIAS_MIN_S and abs(st.gyro_bias) >= GYRO_BIAS_DEADZONE
        st.gyro_applied = st.gyro_bias if applied else 0.0

    def _check_agc(self, st, gps, now, sig):
        """AGC (automatic gain control) of the GNSS front end. Satellites are far below the noise floor,
        so the AGC level is set by noise; extra RF power in the band (a jammer, or a spoofer transmitting
        well above the real signals) makes the receiver turn its gain down. A broken antenna or cable does
        the opposite (less power in -> more gain). Judged against the car's own learned level; when the
        receiver also reports an L5 AGC the L1-minus-L5 difference is used, which cancels slow temperature
        drift and catches the L1-only jammers/spoofers seen at Jammertest."""
        agc = gps.get("agc_db")
        if not _num(agc, -100, 100):
            st.agc_bad = 0
            st.agc_drop = None
            if now < st.agc_until:
                sig["gnss_interference"] = 0.6
            return
        bands = gps.get("agc") if isinstance(gps.get("agc"), dict) else {}
        ref = bands.get("GPS_L5")
        metric = float(agc) - float(ref) if _num(ref, -100, 100) else float(agc)
        if st.agc_base is None:
            st.agc_base, st.agc_n = metric, 1
            return
        drop = st.agc_base - metric
        st.agc_drop = round(drop, 1)
        st.last_signals["agc_drop_db"] = st.agc_drop
        cn0 = gps.get("cn0_dbhz") if gps.get("fix") is True else None
        cn0_drop = (st.cn0_good - float(cn0)) if (_num(cn0) and st.cn0_good is not None) else None
        no_fix = gps.get("fix") is not True
        soft = drop >= AGC_SOFT_DB and ((cn0_drop is not None and cn0_drop >= AGC_SOFT_CN0_DB) or no_fix)
        bad = st.agc_n >= AGC_LEARN_N and (drop >= AGC_JAM_DB or soft)
        st.agc_bad = st.agc_bad + 1 if bad else 0
        if st.agc_bad >= AGC_N:
            st.agc_until = now + AGC_HOLD_S
        if not bad and drop < AGC_SOFT_DB and now >= st.agc_until and "suspected_attack" not in st.active:
            st.agc_n += 1
            alpha = 0.2 if st.agc_n < AGC_LEARN_N else AGC_ALPHA
            st.agc_base += alpha * (metric - st.agc_base)
        if now < st.agc_until:
            d = max(drop, AGC_SOFT_DB)
            sig["gnss_interference"] = min(1.0, 0.6 + max(0.0, d - AGC_JAM_DB) / 20.0)

    def _check_constellations(self, st, gps, lat, lon, now, sig):
        """Cross-constellation consistency.
        Signal domain (gps.const = {constellation: {used, tracked, cn0}}): a constellation that normally
        gives several satellites to the fix drops to ~none while another keeps its usual share. Natural
        blockage removes satellites of every constellation; a jammer or spoofer on one band (Jammertest:
        GPS L1 + Galileo E1, BeiDou B1 kept working) removes only some.
        Position domain (gps.solutions = {name: {lat, lon}}): fixes computed from separate constellation
        groups, or by a second receiver, must agree with the primary fix."""
        const = gps.get("const") if isinstance(gps.get("const"), dict) else None
        if const:
            used = {}
            for c, v in const.items():
                if isinstance(v, dict) and isinstance(c, str) and _num(v.get("used"), 0, 100):
                    used[c[:8]] = float(v["used"])
            if used:
                base = st.const_base
                lost = [c for c, b in base.items() if b >= CONST_BASE_MIN and used.get(c, 0.0) <= CONST_LOST_USED]
                kept = [c for c, b in base.items() if b >= CONST_BASE_MIN and used.get(c, 0.0) >= CONST_KEEP_FRAC * b]
                kept_n = sum(used.get(c, 0.0) for c in kept)
                bad = st.const_n >= CONST_LEARN_N and bool(lost) and bool(kept) and kept_n >= CONST_BASE_MIN
                st.const_bad = st.const_bad + 1 if bad else 0
                if st.const_bad >= CONST_N:
                    st.const_until = now + CONST_HOLD_S
                    st.const_lost = sorted(lost)
                if not bad and now >= st.const_until and "suspected_attack" not in st.active \
                        and not st.last_signals.get("gps_degraded"):
                    st.const_n += 1
                    a = 0.2 if st.const_n < CONST_LEARN_N else 0.02
                    for c, u in used.items():
                        base[c] = u if c not in base else base[c] + a * (u - base[c])
                    if len(base) > 12:
                        for c in sorted(base, key=base.get)[:len(base) - 12]:
                            del base[c]
        if now < st.const_until:
            sig["constellation_split"] = 0.8
        sols = gps.get("solutions") if isinstance(gps.get("solutions"), dict) else None
        if not sols:
            return
        for name, v in list(sols.items())[:8]:
            if not (isinstance(v, dict) and _num(v.get("lat"), -90, 90) and _num(v.get("lon"), -180, 180)):
                continue
            name = str(name)[:16]
            d = haversine(lat, lon, float(v["lat"]), float(v["lon"]))
            typ = st.sol_typ.get(name)
            limit = max(SOL_MIN_M, SOL_K * typ) if typ is not None else SOL_MIN_M * 3
            over = d > limit
            st.sol_bad[name] = st.sol_bad.get(name, 0) + 1 if over else 0
            if not over and "suspected_attack" not in st.active:
                st.sol_typ[name] = d if typ is None else typ + 0.05 * (d - typ)
            if st.sol_bad[name] >= SOL_N:
                key = "receiver_disagreement" if name.upper().startswith("RX") else "constellation_split"
                sig[key] = max(sig.get(key, 0.0), min(1.0, 0.6 + (d / limit - 1.0) / 4.0))
            st.last_signals[f"sol_{name}_m"] = round(d, 1)

    def _check_network(self, st, msg, lat, lon, now, sig):
        """GPS vs the network position (cell towers / Wi-Fi: Android NLP, the modem's cell position, or a
        cell-database centroid). Independent of GNSS, so a GNSS spoofer cannot move it. It is coarse
        (km in the countryside), so only gross disagreement over several fresh network fixes counts."""
        net = msg.get("net")
        if isinstance(net, dict) and _num(net.get("lat"), -90, 90) and _num(net.get("lon"), -180, 180):
            nts = net.get("ts")
            fresh_ts = nts if _num(nts, 1, TS_MAX_MS) else None
            age_ok = fresh_ts is None or abs(msg["ts"] - fresh_ts) <= NET_MAX_AGE_S * 1000
            pos = (round(float(net["lat"]), 6), round(float(net["lon"]), 6))
            if age_ok and (fresh_ts is None or fresh_ts != st.net_last_ts):
                st.net_last_ts = fresh_ts
                acc = float(net["acc_m"]) if _num(net.get("acc_m"), 1, 1e6) else 5000.0
                d = haversine(lat, lon, float(net["lat"]), float(net["lon"]))
                limit = max(NET_K * acc, NET_MIN_M)
                st.net_dist = round(d)
                st.last_signals["net_dist_m"] = st.net_dist
                # the same network fix repeated is not new evidence: Oligeri traces show Android's network
                # position stuck on ONE value for a whole 30-min drive while the car moved 15 km (stale)
                if pos != st.net_last_pos:
                    st.net_last_pos = pos
                    st.net_win.append(d > limit)
                    st.net_bad = sum(st.net_win)
                    if len(st.net_win) == NET_WIN and st.net_bad >= NET_BAD_OF_WIN:
                        st.net_until = now + NET_HOLD_S
                        st.net_strength = min(1.0, 0.6 + (d / limit - 1.0) / 2.0)
        if now < st.net_until:
            sig["network_position_mismatch"] = getattr(st, "net_strength", 0.6)

    def _advance(self, st, msg, now):
        # time step: prefer the vehicle's own timestamps (Kafka delivers in bursts, so arrival
        # gaps jitter); fall back to arrival time when the device clock looks wrong
        dt_recv = (now - st.last_now) if st.last_now is not None else 1.0
        if dt_recv > LONG_GAP_S:                       # no data for a while: integration lost
            st.psi_resync = True
            st.fixes_since_gap = 0
            st.straight_n = 0
            st.hist.clear()
            st.dr_flags.clear()
            st.prev_fix = None
            st.stop_fixes = []
            st.creep_n = 0
            st.sprt = 0.0
        ts = msg.get("ts")
        seq = msg.get("seq")
        seq_step = None
        if isinstance(seq, int) and not isinstance(seq, bool):
            if st.last_seq_adv is not None and 0 < seq - st.last_seq_adv <= 10:
                seq_step = seq - st.last_seq_adv
            st.last_seq_adv = seq
        dt = dt_recv
        clock_suspect = any(st.clock_flags)
        if clock_suspect and seq_step is not None:
            # the device clock is under suspicion and arrival times jitter: count messages instead,
            # at the interval learned while the clock was healthy
            dt = seq_step * st.period
        elif isinstance(ts, int) and not isinstance(ts, bool) and 0 < ts < TS_MAX_MS:
            if st.last_ts_adv is not None:
                dt_ts = (ts - st.last_ts_adv) / 1000.0
                # bursts only compress arrival gaps, so a device step longer than the arrival gap is
                # trusted - but only up to a plausible message interval: a device clock that JUMPS
                # (clock attack, resync) must not turn into an 8 s step of yaw integration
                if 0.0 < dt_ts < 10.0 and (abs(dt_ts - dt_recv) < 3.0 or dt_recv < dt_ts <= BURST_MAX_STEP_S):
                    dt = dt_ts
                    if seq_step == 1 and not clock_suspect:
                        st.period += 0.05 * (min(max(dt_ts, 0.2), 5.0) - st.period)
        if isinstance(ts, int) and not isinstance(ts, bool) and 0 < ts < TS_MAX_MS:
            st.last_ts_adv = ts
        st.dt = min(max(dt, 0.05), LONG_GAP_S)
        st.last_now = now
        imu = msg.get("imu") if isinstance(msg.get("imu"), dict) else {}
        yaw = imu.get("yaw_rate_dps")
        st.last_yaw_raw = float(yaw) if _num(yaw, -720, 720) else 0.0
        st.last_dpsi = (st.last_yaw_raw - st.gyro_applied) * st.dt if _num(yaw, -720, 720) else 0.0
        if not _num(yaw, -720, 720):
            st.psi_resync = True
        if st.psi is not None:
            st.psi = (st.psi + st.last_dpsi) % 360.0

    @staticmethod
    def _creep(fixes):
        """Least-squares velocity of GPS fixes during a stop -> (speed m/s, displacement m, t-stat)."""
        if len(fixes) < STOP_MIN_FIXES or fixes[-1][0] - fixes[0][0] < 8.0:
            return None
        if max(f[3] for f in fixes) > CREEP_MAX_HDOP:
            return None
        t0, lat0, lon0 = fixes[0][0], fixes[0][1], fixes[0][2]
        kx = math.cos(math.radians(lat0)) * EARTH_R * math.pi / 180.0
        ky = EARTH_R * math.pi / 180.0
        ts = [f[0] - t0 for f in fixes]
        xs = [(f[2] - lon0) * kx for f in fixes]
        ys = [(f[1] - lat0) * ky for f in fixes]
        n = len(ts)
        tm = sum(ts) / n
        stt = sum((t - tm) ** 2 for t in ts)
        if stt <= 0:
            return None
        out = []
        for zs in (xs, ys):
            zm = sum(zs) / n
            v = sum((t - tm) * (z - zm) for t, z in zip(ts, zs)) / stt
            res = [z - (zm + v * (t - tm)) for t, z in zip(ts, zs)]
            se = math.sqrt(sum(r * r for r in res) / max(n - 2, 1) / stt)
            out.append((v, se))
        (vx, sx), (vy, sy) = out
        speed = math.hypot(vx, vy)
        se = math.sqrt((vx * sx) ** 2 + (vy * sy) ** 2) / speed if speed > 0 else 1.0
        return speed, speed * (ts[-1] - ts[0]), speed / max(se, 1e-6)

    def _dr_residual(self, st):
        h = st.hist
        if len(h) < 3 or h[-1][0] - h[0][0] < DR_MIN_SPAN_S:
            return None
        _, lat, lon, odo_prev, _, _ = h[0]
        path = turn_tol = 0.0
        for (_, _, _, odo, psi_after, dpsi) in list(h)[1:]:
            step = max(0.0, odo - odo_prev)
            lat, lon = project(lat, lon, psi_after - dpsi / 2.0, step)
            path += step
            turn_tol += 0.5 * abs(math.radians(dpsi)) * step
            odo_prev = odo
        residual = haversine(lat, lon, h[-1][1], h[-1][2])
        tol = 25.0 + turn_tol + 0.025 * path
        return residual, tol

    def _check_clock(self, st, ts, now, warm, sig):
        backwards = st.last_ts is not None and ts < st.last_ts - 500
        st.last_ts = ts
        if st.late:                                    # recorded earlier, delivered now: can't judge
            st.clock_flags.append(backwards and warm)
            if sum(st.clock_flags) >= 3:
                sig["clock_anomaly"] = 0.6
            return
        offset = ts - now * 1000.0
        if st.clock_base is None:
            st.clock_base = offset
        dev = offset - st.clock_base
        flag = (abs(dev) > 2000 or backwards) and warm
        st.clock_flags.append(flag)
        if not flag:
            alpha = 0.2 if not warm else 0.02     # adapt fast during warm-up (consumer lag settles)
            st.clock_base += alpha * (offset - st.clock_base)
        if sum(st.clock_flags) >= 3:
            sig["clock_anomaly"] = min(1.0, 0.5 + abs(dev) / 20000.0)
        st.last_signals["clock_dev_ms"] = int(dev)

    def _check_fuel(self, st, can, odo_m, now, sig):
        fuel = can.get("fuel_l")
        if not _num(fuel, 0, 500):
            return
        fuel = float(fuel)
        moving = st.last_wheel_kmh > 2.0
        # fuel can only go UP at a pump, i.e. while stopped. A rise while driving - in one step or a
        # slow creep - is a forged or faulty gauge (sloshing is a few tenths of a litre, damped)
        if moving:
            st.stop_since = None
        elif st.stop_since is None:
            st.stop_since = now
        if not moving and now - st.stop_since >= 60.0:
            st.fuel_low = fuel                           # parked a minute or more: refuel possible
        else:
            st.fuel_low = fuel if st.fuel_low is None else min(st.fuel_low, fuel)
            if fuel - st.fuel_low > FUEL_RISE_L:
                st.fuel_rise_until = now + 120.0
                st.fuel_low = fuel                       # report once per rise, then re-arm
        if now < st.fuel_rise_until:
            sig["fuel_reading_rise"] = 1.0
        if st.fuel_hist and fuel > st.fuel_hist[-1][1] + 2.0:
            st.fuel_hist.clear()                         # refuelled: start a new window
        st.fuel_hist.append((now, fuel, odo_m))
        while st.fuel_hist and now - st.fuel_hist[0][0] > FUEL_WIN_S:
            st.fuel_hist.popleft()
        if len(st.fuel_hist) < 20 or now - st.fuel_hist[0][0] < FUEL_MIN_SPAN_S:
            return
        head = sorted(f for _, f, _ in list(st.fuel_hist)[:10])
        tail = sorted(f for _, f, _ in list(st.fuel_hist)[-10:])
        used = head[5] - tail[5]                          # medians: gauge noise and sloshing
        span_h = (st.fuel_hist[-1][0] - st.fuel_hist[0][0]) / 3600.0
        dist_km = max(0.0, (st.fuel_hist[-1][2] - st.fuel_hist[0][2]) / 1000.0)
        allowed = dist_km * FUEL_L_PER_KM_MAX + span_h * FUEL_IDLE_L_PER_H
        # ... and still happening: the last minute alone must show excess too, so the alert ends
        # soon after the leak is fixed instead of lingering for the whole window
        recent = [x for x in st.fuel_hist if now - x[0] <= 60.0]
        ongoing = False
        if len(recent) >= 20:
            rh = sorted(f for _, f, _ in recent[:8])
            rt = sorted(f for _, f, _ in recent[-8:])
            r_used = rh[4] - rt[4]
            r_allowed = (max(0.0, (recent[-1][2] - recent[0][2]) / 1000.0) * FUEL_L_PER_KM_MAX
                         + (recent[-1][0] - recent[0][0]) / 3600.0 * FUEL_IDLE_L_PER_H)
            ongoing = r_used - r_allowed > FUEL_EXCESS_L / 2
        if used - allowed > FUEL_EXCESS_L and ongoing:
            sig["fuel_loss"] = min(1.0, 0.6 + (used - allowed) / 3.0)

    def _check_tyres(self, st, psi, sig):
        factor = 1.0 + st.heat
        if st.tyre_cold is None:
            st.tyre_cold = [p / factor for p in psi]
            st.tyre_prev = list(psi)
            return
        worst = 0.0
        moving = st.last_wheel_kmh > 2.0
        for i, p in enumerate(psi):
            step = p - st.tyre_prev[i]
            others = [abs(q - st.tyre_prev[j]) for j, q in enumerate(psi) if j != i]
            if moving and abs(step) > TYRE_JUMP_PSI and max(others, default=0.0) < 1.0:
                # one tyre changed by >3 psi in a second while driving: physically impossible
                # (pressure follows heat over minutes); a punctured tyre bleeds over seconds at least
                st.tyre_jump_until = st.last_seen + 120.0
                st.tyre_cold[i] = p / factor          # rebase so the jump is reported once, not as a leak
                st.tyre_low[i] = 0
            elif step > 2.0 and not moving:          # refill (only possible while stopped)
                st.tyre_cold[i] = p / factor
                st.tyre_low[i] = 0
            residual = p - st.tyre_cold[i] * factor
            st.tyre_low[i] = st.tyre_low[i] + 1 if residual < -2.0 else 0
            if st.tyre_low[i] >= 5:
                worst = max(worst, min(1.0, 0.5 + (-residual - 2.0) / 6.0))
        st.tyre_prev = list(psi)
        if worst:
            sig["tyre_pressure_loss"] = worst

    # -- labels & alert lifecycle ---------------------------------------------
    def _classify(self, st, signals, dq, now):
        if dq:
            return {"data_quality": (0.9, sorted(signals), "message failed validation or was a duplicate")}
        labels = {}
        attack_sig = {k: v for k, v in signals.items() if k in SPOOF_SIGNATURE or k in KINEMATIC}
        # map-only disagreement (car's own sensors all agree with GPS) = map gap, not a car problem
        st.last_signals["unmapped_road"] = "off_road" in signals and not any(
            k not in MAP_ONLY for k in attack_sig)
        if not any(k not in SUPPORT_ONLY for k in attack_sig):
            attack_sig = {}                   # map / audit evidence only ever supports other evidence
        # a jump with a normal signal and a plausible tower is a receiver re-acquiring, not a spoof
        corroborated = ("gnss_anomaly" in signals or "tower_mismatch" in signals
                        or "network_position_mismatch" in signals or "gnss_interference" in signals)
        if not corroborated:
            attack_sig.pop("position_jump", None)     # one-off re-acquisition: no label on its own
        has_signature = any(k in SPOOF_SIGNATURE for k in attack_sig)
        conf = 1.0
        for k, v in attack_sig.items():
            conf *= 1.0 - WEIGHTS[k] * v
        conf = 1.0 - conf
        damp = 1.0
        if now - st.first_seen < WARMUP_S:
            damp *= 0.7
        if not st.last_signals.get("tower_known", False):
            damp *= 0.7
        # enough GNSS samples to judge the signature; a receiver that reports no C/N0 at all (fleet profile)
        # can never be judged, so GPS-vs-wheels disagreement is reported as a fault to check, not dropped
        signal_known = len(st.cn0) >= 8 or "cn0" in self.absent
        # frozen position + normal signal = stuck receiver; frozen + spoofer signal = stationary spoof
        rf = "gnss_interference" in signals or "constellation_split" in signals
        frozen_fault = "gps_frozen" in signals and "gnss_anomaly" not in signals and not rf
        if (frozen_fault or "gps_dropout" in signals) and not rf:
            st.receiver_fault_until = now + 120     # a receiver symptom: don't extend an attack over it
        # a stationary GPS signature alone is not an attack: it goes to maintenance (below), and it
        # triggers a challenge. Only corroborating evidence (challenge, audit, signal, tower) makes an attack.
        spoof_keys = {k for k in attack_sig if k in SPOOF_SIGNATURE}
        uncorroborated = bool(spoof_keys) and spoof_keys <= STATIONARY_SIGNATURE
        fresh_attack = False
        if has_signature and conf >= 0.35 and not frozen_fault and not uncorroborated:
            fresh_attack = True
            labels["suspected_attack"] = (round(conf * damp, 3), sorted(attack_sig),
                                          self._reason(attack_sig))
        elif attack_sig and not frozen_fault and now < st.attack_recent_until and \
                now >= st.receiver_fault_until and any(k in STICKY_SIGNALS for k in attack_sig):
            # same car was confirmed attacked minutes ago: further GPS disagreement is the same
            # incident, not a new maintenance job (stops the label flapping attack <-> fault)
            labels["suspected_attack"] = (round(max(conf, 0.35) * damp, 3), sorted(attack_sig),
                                          "continuing: this car was confirmed under attack recently; "
                                          + self._reason(attack_sig))
        elif attack_sig and not has_signature and st.last_signals.get("gps_degraded") and not frozen_fault:
            pass   # urban canyon / multipath: environment, not a vehicle fault (flagged in vehicle_state)
        elif uncorroborated and not frozen_fault:
            labels["sensor_fault"] = (round(min(0.9, conf + 0.2) * damp, 3), sorted(spoof_keys),
                                      "GPS moves while the car is stopped; no corroborating evidence yet: "
                                      "maintenance check, challenge requested before any attack call")
        elif attack_sig and ((not has_signature and signal_known) or frozen_fault):
            # GPS disagrees with wheels/IMU but the signal looks normal and the tower agrees:
            # receiver fault, not spoofing. Goes to maintenance.
            labels["sensor_fault"] = (round(min(0.9, conf + 0.2) * damp, 3), sorted(attack_sig),
                                      "GPS inconsistent with wheel/IMU, normal GNSS signal, tower agrees")
        if fresh_attack:
            # only a fresh, corroborated attack opens the window; a 'continuing' label must not extend it,
            # or one false alarm chains into minutes of heading-error alerts labelled as attack
            st.attack_recent_until = now + ATTACK_STICKY_S
        faults = {k: v for k, v in signals.items() if k in FAULT_ONLY}
        if "suspected_attack" in labels:
            faults.pop("gps_frozen", None)            # explained by the spoof
            if rf:
                faults.pop("gps_dropout", None)       # explained by the jammer: not a receiver to repair
        if faults:
            fc = 1.0
            for k, v in faults.items():
                fc *= 1.0 - WEIGHTS[k] * v
            prev = labels.get("sensor_fault")
            names = sorted(set(faults) | set(prev[1] if prev else []))
            labels["sensor_fault"] = (round(max(1.0 - fc, prev[0] if prev else 0.0), 3), names,
                                      self._reason(faults) if not prev else prev[2] + "; " + self._reason(faults))
        return labels

    @staticmethod
    def _reason(sig):
        text = {
            "position_jump": "position jumped further than the odometer allows",
            "creep_while_stopped": "GPS position keeps moving while wheels and IMU say the car is stopped",
            "jump_while_stopped": "GPS position jumped with good signal while the car stood still",
            "tower_mismatch": "position is outside the serving cell tower's coverage",
            "clock_anomaly": "message clock jumped against server time",
            "gnss_anomaly": "GNSS signal unnaturally strong and uniform (spoofer signature)",
            "dr_residual": "GPS track drifts away from odometer+IMU dead reckoning",
            "speed_mismatch": "GPS speed disagrees with wheel speed",
            "gps_dropout": "no GPS fix",
            "gps_frozen": "GPS position frozen while the odometer advances",
            "tyre_pressure_loss": "tyre pressure below thermal-model expectation",
            "off_road": "position is off the mapped road network",
            "altitude_mismatch": "reported altitude does not match the terrain at that position",
            "altitude_impossible": "reported altitude is over 150 m off the terrain with a good fix: GPS data is false",
            "cell_signal_inconsistent": "serving-cell signal strength contradicts the GPS distance to that tower",
            "odometer_rollback": "odometer went backwards: rollback / tampering or an instrument-cluster swap",
            "tyre_reading_jump": "a tyre pressure reading jumped by more than 3 psi in one second while driving",
            "imu_accel_fault": "accelerometer disagrees with the change in wheel speed",
            "fuel_reading_rise": "fuel level rose while the car was driving (no stop at a pump): gauge forged or faulty",
            "engine_vs_gps": "GPS says the car is moving while wheels are still and the engine idles",
            "osnma_lost": "Galileo authentication (OSNMA) lost on a receiver that normally has it",
            "challenge_failed": "challenge failed: the car's own tower readings contradict its GPS position",
            "challenge_unanswered": "the car did not answer two challenges",
            "challenge_disagrees": "challenge: the car's own cell signal strengths fit its GPS position poorly",
            "audit_confirmed": "trip audit confirmed: the GPS track disagrees with the car's sensors and cells, "
                               "and a fresh cell challenge backs that up",
            "fuel_loss": "fuel dropping faster than the distance driven explains (leak or theft)",
            "sensor_tampered": "a sensor reading failed its signature check (changed after signing, or replayed)",
            "wheel_sensor_fault": "wheel-speed sensor reads zero while the engine drives the car",
            "odometer_fault": "odometer frozen or disagreeing with wheel speed",
            "gyro_fault": "gyro reports turning on a straight road (bias)",
            "tyre_sensor_fault": "a tyre-pressure sensor is frozen",
            "fuel_sensor_fault": "fuel-level sender frozen over several km",
            "rpm_sensor_fault": "engine-speed reading frozen while speed changes",
            "audit_gps_inconsistent": "trip audit: the GPS track disagrees with the car's sensors and the cells it passed",
            "can_inconsistent": "trip audit: the car's own sensors disagree with each other",
            "gnss_interference": "RF power in the GNSS band: receiver gain (AGC) collapsed below the car's own "
                                 "level (jamming, or a spoofer transmitting over the real signals)",
            "constellation_split": "constellations disagree: some dropped out of the fix (or give a different "
                                   "position) while others are normal - band-selective jamming/spoofing",
            "receiver_disagreement": "the car's two GNSS receivers disagree on its position",
            "network_position_mismatch": "GPS position is far from the cell/Wi-Fi network position",
        }
        return "; ".join(text.get(k, k) for k in sorted(sig, key=lambda k: -sig[k]))

    def _decide(self, st, now, signals, dq, msg):
        out = []
        labels = self._classify(st, signals, dq, now)
        if "suspected_attack" in labels and "sensor_fault" in st.active and "sensor_fault" not in labels:
            ep = st.active.pop("sensor_fault")        # the attack explains the GPS disagreement
            out.append(self._alert(st, "sensor_fault", "cleared", 0.0, [],
                                   "reclassified as suspected_attack", {}, msg, now, ep))
        for label, (conf, names, reason) in labels.items():
            ep = st.active.get(label)
            if ep is None:
                ep = st.active[label] = {"alert_id": str(uuid.uuid4()), "since": now,
                                         "last_emit": 0.0, "last_seen": now, "peak": 0.0}
            ep["last_seen"] = now
            ep["peak"] = max(ep["peak"], conf)
            if now - ep["last_emit"] >= REEMIT_EVERY_S:
                ep["last_emit"] = now
                out.append(self._alert(st, label, "active", conf, names, reason, signals, msg, now, ep))
        for label in list(st.active):
            ep = st.active[label]
            if label not in labels and now - ep["last_seen"] >= CLEAR_AFTER_S:
                out.append(self._alert(st, label, "cleared", 0.0, [], "no evidence for "
                                       f"{CLEAR_AFTER_S}s", {}, msg, now, ep))
                del st.active[label]
                if label in ("suspected_attack", "sensor_fault"):
                    # the dead-reckoning window still holds the incident (and a heading that was
                    # frozen through it); re-seed and start fresh so it can't resurface later
                    st.hist.clear()
                    st.dr_flags.clear()
                    st.psi_resync = True
        st.last_signals["labels"] = sorted(st.active)
        self.stats["alerts"] += len(out)
        return out

    def _alert(self, st, label, state, conf, names, reason, signals, msg, now, ep):
        gps = msg.get("gps") if isinstance(msg.get("gps"), dict) else {}
        cell = msg.get("cell") if isinstance(msg.get("cell"), dict) else {}
        return {
            "msg_id": str(uuid.uuid4()),
            "type": "alert",
            "source": "shadowcheck-detector",
            "alert_id": ep["alert_id"],
            "vehicle_id": st.vid,
            "route_id": st.route_id,
            "ts": int(now * 1000),
            "telemetry_ts": msg.get("ts") if isinstance(msg.get("ts"), int) else None,
            "label": label,
            "state": state,
            "confidence": conf,
            "peak_confidence": round(ep["peak"], 3),
            "active_since": int(ep["since"] * 1000),
            "scope": "single",
            "signals_triggered": names,
            "signals": {k: round(v, 3) for k, v in signals.items()},
            "reason": reason,
            "position": {"lat": gps.get("lat"), "lon": gps.get("lon")},
            "tower_id": cell.get("tower_id"),
            "warmup": now - st.first_seen < WARMUP_S,
        }

    def _trust(self, st, signals, now):
        """0..1 trust in this fix: evidence against it, the car's labels and its sensor health."""
        t = 1.0
        for k, v in signals.items():
            if k in SPOOF_SIGNATURE or k in KINEMATIC or k in ("gps_frozen",):
                t *= 1.0 - WEIGHTS.get(k, 0.3) * v
        if "suspected_attack" in st.active:
            t = min(t, 0.1)
        if "sensor_fault" in st.active:
            t *= 0.6
        if st.last_signals.get("gps_degraded"):
            t *= 0.8
        if now - st.first_seen < WARMUP_S:
            t *= 0.8
        return round(max(0.0, t * (0.5 + 0.5 * st.health)), 3)

    def _trusted(self, st, state):
        trust = state["trust"]
        return {
            "msg_id": str(uuid.uuid4()),
            "type": "trusted_location",
            "source": "shadowcheck-detector",
            "vehicle_id": st.vid,
            "ts": state["ts"],
            "lat": state["lat"],
            "lon": state["lon"],
            "trust": trust,
            "status": "trusted" if trust >= 0.7 else "degraded" if trust >= 0.4 else "untrusted",
            "labels": state["labels"],
        }

    def _quarantine(self, st, msg, now, why):
        return {
            "msg_id": str(uuid.uuid4()),
            "type": "quarantine",
            "source": "shadowcheck-detector",
            "vehicle_id": st.vid,
            "ts": int(now * 1000),
            "reason": why,
            "telemetry": msg,
        }

    def _vehicle_state(self, st, msg, now, signals):
        gps = msg["gps"]
        can = msg.get("can") if isinstance(msg.get("can"), dict) else {}
        cell = msg.get("cell") if isinstance(msg.get("cell"), dict) else {}
        risk = 1.0
        for k, v in signals.items():
            risk *= 1.0 - WEIGHTS.get(k, 0.3) * v
        return {
            "msg_id": str(uuid.uuid4()),
            "type": "vehicle_state",
            "source": "shadowcheck-detector",
            "vehicle_id": st.vid,
            "route_id": st.route_id,
            "ts": int(now * 1000),
            "lat": gps.get("lat"),
            "lon": gps.get("lon"),
            "gps_speed_kmh": gps.get("speed_kmh"),
            "wheel_speed_kmh": can.get("wheel_speed_kmh"),
            "cn0_dbhz": gps.get("cn0_dbhz"),
            "hdop": gps.get("hdop"),
            "sats": gps.get("sats"),
            "alt_m": gps.get("alt_m"),
            "tower_id": cell.get("tower_id"),
            "risk": round(1.0 - risk, 3),
            "labels": sorted(st.active),
            "signals": {k: round(v, 3) for k, v in signals.items()},
            "dr_residual_m": st.last_signals.get("dr_residual_m"),
            "tower_dist_m": st.last_signals.get("tower_dist_m"),
            "clock_dev_ms": st.last_signals.get("clock_dev_ms"),
            "creep_ms": st.last_signals.get("creep_ms"),
            "gps_degraded": bool(st.last_signals.get("gps_degraded")),
            "gps_degraded_unverified": bool(st.last_signals.get("gps_degraded_unverified")),
            "osnma": st.osnma,
            "fuel_l": can.get("fuel_l"),
            "rpm": can.get("rpm"),
            "trust": self._trust(st, signals, now),
            "health": round(st.health, 3),
            "challenge": st.challenge_state,
            "excluded_sensors": sorted(st.excluded),
            "signed": None if self.auth is None or not self.auth.enabled else not st.sig_bad,
            "road_dist_m": st.last_signals.get("road_dist_m"),
            "alt_dev_m": st.last_signals.get("alt_dev_m"),
            "unmapped_road": bool(st.last_signals.get("unmapped_road")),
            "on_structure": bool(st.last_signals.get("on_structure")),
            "warmup": now - st.first_seen < WARMUP_S,
            "agc_drop_db": st.agc_drop,
            "net_dist_m": st.net_dist,
            "const_lost": list(st.const_lost) if now < st.const_until else [],
        }
