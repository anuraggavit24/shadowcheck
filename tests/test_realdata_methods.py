"""
Round 5: tests for the three real-data methods (AGC interference, cross-constellation / cross-receiver
consistency, network position) and the fleet sensor profile (ABSENT_SENSORS).
"""
import math
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "transforms", "detector"))
from detector import Detector, validate  # noqa: E402

T0 = 1_726_000_000.0
LAT0, LON0 = 69.20, 15.85
PHONE = ["wheel", "odo", "gyro", "accel", "rpm", "fuel", "tyres", "cell", "ignition", "hdop"]


def msg(i, lat=None, lon=None, fix=True, agc=33.0, agc5=28.0, cn0=40.0, const=None, sols=None, net=None,
        vid="P1", speed_kmh=36.0):
    """A phone-like message (no CAN, no tyres): 10 m/s north."""
    lat = LAT0 + (i * 10.0) / 111_195.0 if lat is None else lat
    lon = LON0 if lon is None else lon
    g = {"fix": fix}
    if fix:
        g.update(lat=lat, lon=lon, speed_kmh=speed_kmh, heading_deg=0.0, cn0_dbhz=cn0, sats=20)
    if agc is not None:
        g["agc_db"] = agc
        g["agc"] = {"GPS_L1": agc, "GPS_L5": agc5}
    if const is not None:
        g["const"] = const
    if sols is not None:
        g["solutions"] = sols
    m = {"type": "telemetry", "vehicle_id": vid, "msg_id": f"{vid}-{i}", "seq": i + 1,
         "ts": int((T0 + i) * 1000), "gps": g}
    if net is not None:
        m["net"] = net
    return m


def run(det, msgs):
    out = []
    for m in msgs:
        out.append((m, det.process(m, m["ts"] / 1000.0 + 0.3)))
    return out


def states(res):
    return [ev for _, evs in res for ev in evs if ev["type"] == "vehicle_state"]


def alerts(res, label=None):
    return [ev for _, evs in res for ev in evs if ev["type"] == "alert" and ev["state"] == "active"
            and (label is None or ev["label"] == label)]


# ------------------------------------------------------------------ sensor profile
def test_profile_makes_phone_messages_valid_but_message_cannot_claim_it():
    m = msg(0)
    assert validate(m, frozenset(PHONE)) == []
    # without the server-side profile the same message is invalid: the message itself cannot switch
    # checks off by leaving sensors out
    p = validate(m, frozenset())
    assert "can_missing" in p and "imu_missing_or_invalid" in p and "tyres_invalid" in p


def test_present_values_are_still_range_checked_under_a_profile():
    m = msg(0)
    m["can"] = {"wheel_speed_kmh": 9999}
    assert "wheel_speed_invalid" in validate(m, frozenset(PHONE))


def test_net_block_validated():
    m = msg(0, net={"lat": 123.0, "lon": 15.0})
    assert "net_invalid" in validate(m, frozenset(PHONE))


def test_phone_profile_runs_without_errors():
    det = Detector({}, log=lambda s: None, absent=PHONE)
    run(det, [msg(i) for i in range(300)])
    assert det.stats["errors"] == 0 and det.stats["invalid"] == 0


# ------------------------------------------------------------------ AGC
def test_agc_clean_noise_gives_no_interference():
    rng = random.Random(1)
    det = Detector({}, log=lambda s: None, absent=PHONE)
    res = run(det, [msg(i, agc=33.0 + rng.gauss(0, 0.6) + 0.002 * i, agc5=28.0 + rng.gauss(0, 0.3))
                    for i in range(1200)])
    assert not any("gnss_interference" in s["signals"] for s in states(res))
    assert not alerts(res)


def test_agc_collapse_with_fix_lost_is_an_attack_not_a_broken_receiver():
    det = Detector({}, log=lambda s: None, absent=PHONE)
    ms = [msg(i) for i in range(200)] + [msg(i, fix=False, agc=2.0) for i in range(200, 260)]
    res = run(det, ms)
    att = alerts(res, "suspected_attack")
    assert att and "gnss_interference" in att[0]["signals_triggered"]
    # the lost fix is explained by the jammer: no "repair the receiver" ticket
    tickets = [ev for _, evs in res for ev in evs if ev["type"] == "maintenance_ticket"
               and ev.get("state") == "open" and "gps_dropout" in str(ev.get("fault"))]
    assert not tickets


def test_agc_soft_drop_needs_cn0_drop_too():
    det = Detector({}, log=lambda s: None, absent=PHONE)
    # 3 dB AGC drop alone (no C/N0 change) is not enough ...
    res = run(det, [msg(i) for i in range(200)] + [msg(i, agc=30.0) for i in range(200, 260)])
    assert not any("gnss_interference" in s["signals"] for s in states(res))
    # ... with C/N0 down 5 dB it is (Jammertest 2.6.1: AGC -3 dB, C/N0 -5 dB)
    det = Detector({}, log=lambda s: None, absent=PHONE)
    res = run(det, [msg(i) for i in range(200)] + [msg(i, agc=30.0, cn0=35.0) for i in range(200, 260)])
    assert any("gnss_interference" in s["signals"] for s in states(res))


def test_agc_band_differential_ignores_common_gain_drift():
    det = Detector({}, log=lambda s: None, absent=PHONE)
    # both bands drift down 8 dB together (temperature / front-end): L1-L5 stays put
    ms = [msg(i, agc=33.0 - max(0, i - 200) * 0.2, agc5=28.0 - max(0, i - 200) * 0.2) for i in range(240)]
    res = run(det, ms)
    assert not any("gnss_interference" in s["signals"] for s in states(res))


# ------------------------------------------------------------------ constellations
def C3(gps, gal, bds):
    return {"GPS": {"used": gps, "tracked": max(gps, 8), "cn0": 40.0},
            "GAL": {"used": gal, "tracked": max(gal, 7), "cn0": 39.0},
            "BDS": {"used": bds, "tracked": max(bds, 10), "cn0": 40.0}}


def test_constellation_split_when_gps_and_galileo_drop_but_beidou_stays():
    det = Detector({}, log=lambda s: None, absent=PHONE)
    ms = [msg(i, const=C3(8, 7, 10)) for i in range(150)] + [msg(i, const=C3(0, 0, 10)) for i in range(150, 170)]
    res = run(det, ms)
    st = states(res)[-1]
    assert "constellation_split" in st["signals"] and set(st["const_lost"]) == {"GAL", "GPS"}
    assert alerts(res, "suspected_attack")


def test_all_constellations_dropping_together_is_blockage_not_an_attack():
    det = Detector({}, log=lambda s: None, absent=PHONE)
    ms = [msg(i, const=C3(8, 7, 10)) for i in range(150)] + [msg(i, const=C3(1, 1, 1)) for i in range(150, 180)]
    res = run(det, ms)
    assert not any("constellation_split" in s["signals"] for s in states(res))


def test_second_receiver_disagreement():
    det = Detector({}, log=lambda s: None, absent=PHONE)
    ms = []
    for i in range(200):
        lat = LAT0 + (i * 10.0) / 111_195.0
        off = 3.0 if i < 150 else 500.0
        ms.append(msg(i, sols={"RX2": {"lat": lat + off / 111_195.0, "lon": LON0}}))
    res = run(det, ms)
    assert any("receiver_disagreement" in s["signals"] for s in states(res))


def test_constellation_position_split_is_a_spoof_signature():
    det = Detector({}, log=lambda s: None, absent=PHONE)
    ms = []
    for i in range(200):
        lat = LAT0 + (i * 10.0) / 111_195.0
        off = 5.0 if i < 150 else 800.0
        ms.append(msg(i, sols={"GLO+BDS": {"lat": lat + off / 111_195.0, "lon": LON0}}))
    res = run(det, ms)
    assert any("constellation_split" in s["signals"] for s in states(res))


# ------------------------------------------------------------------ network position
def netfix(i, lat, lon, acc=1000.0):
    return {"lat": lat, "lon": lon, "acc_m": acc, "ts": int((T0 + i) * 1000), "src": "test"}


def test_network_far_on_four_of_five_distinct_fixes():
    det = Detector({}, log=lambda s: None, absent=PHONE)
    ms = []
    for i in range(200):
        lat = LAT0 + (i * 10.0) / 111_195.0
        if i % 20 == 0:                          # a new network fix every 20 s
            far = i >= 100
            n = netfix(i, lat + (0.45 if far else 0.005) + i * 1e-6, LON0)   # 50 km away vs 550 m
        ms.append(msg(i, net=n))
    res = run(det, ms)
    assert any("network_position_mismatch" in s["signals"] for s in states(res))


def test_lone_network_outlier_is_ignored():
    det = Detector({}, log=lambda s: None, absent=PHONE)
    ms = []
    for i in range(300):
        lat = LAT0 + (i * 10.0) / 111_195.0
        if i % 15 == 0:
            outlier = i in (120, 135)            # Android NLP: one 36 km fix, repeated once
            n = netfix(i, lat + (0.33 if outlier else 0.004 + i * 1e-6), LON0, acc=3800.0)
        ms.append(msg(i, net=n))
    res = run(det, ms)
    assert not any("network_position_mismatch" in s["signals"] for s in states(res))


def test_stuck_network_position_is_stale_not_evidence():
    det = Detector({}, log=lambda s: None, absent=PHONE)
    ms = []
    for i in range(1500):                        # drive 15 km away from a network fix that never changes
        n = netfix(i, LAT0, LON0, acc=1000.0)
        ms.append(msg(i, net=n))
    res = run(det, ms)
    assert not any("network_position_mismatch" in s["signals"] for s in states(res))
