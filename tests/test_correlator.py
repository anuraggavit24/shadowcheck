"""
Fleet-correlator regression tests (Round 4): incidents must not be invented from unrelated faults,
real multi-car attacks must merge into one incident, incidents close, and the correlator recovers
after a restart. Simulated data, in-process.   python -m pytest -q tests/test_correlator.py
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "tools"), os.path.join(ROOT, "transforms", "correlator")]
import acceptance as A                         # noqa: E402  (Pipeline = simulator -> detector -> correlator)
import correlator as C                         # noqa: E402
from detector import haversine                 # noqa: E402

WORLD = os.path.join(ROOT, "data", "world")


def pipeline(seed=5):
    fleet, det = A.make(WORLD, seed, challenges=True)
    return fleet, A.Pipeline(fleet, det, seed, WORLD)


def test_single_receiver_fault_is_not_jamming():
    fleet, r = pipeline()
    r.step(200)
    fleet.start_fault(fleet.vehicles["V07"], "gps_dropout", r.t, duration=60)
    r.step(120)
    assert not [i for i in r.incidents() if i["kind"] == "suspected_jamming"]


def test_two_unrelated_dropouts_far_apart_are_not_one_incident():
    fleet, r = pipeline()
    r.step(200)
    cars = list(fleet.vehicles.values())
    a = cars[0]
    b = max(cars, key=lambda v: haversine(a.lat, a.lon, v.lat, v.lon))     # far side of the city
    fleet.start_fault(a, "gps_dropout", r.t, duration=60)
    fleet.start_fault(b, "gps_dropout", r.t, duration=60)
    r.step(120)
    assert not [i for i in r.incidents() if i["kind"] == "suspected_jamming"]


def test_one_spoofed_car_is_single_not_regional():
    fleet, r = pipeline()
    r.step(200)
    fleet.start_attack(fleet.vehicles["V07"], "jump", r.t, duration=60)
    r.step(150)
    kinds = {i["kind"] for i in r.incidents()}
    assert "regional_spoof" not in kinds


def test_regional_spoof_merges_and_closes():
    fleet, r = pipeline()
    r.step(200)
    msg = fleet.start_regional(fleet.vehicles["V07"], 2500, r.t, duration=90)
    victims = set(re.findall(r"V\d{2}", msg))
    r.step(240)
    reg = [i for i in r.incidents() if i["kind"] == "regional_spoof"]
    assert len(reg) == 1 and victims <= set(reg[0]["all_vehicles"])
    assert reg[0]["state"] == "closed"


def test_correlator_restart_mid_incident_recovers():
    fleet, r = pipeline()
    r.step(200)
    fleet.start_regional(fleet.vehicles["V07"], 2500, r.t, duration=150)
    r.step(40)
    r.cor = C.Correlator(r.cor.towers, log=lambda s: None)     # crash + restart: state lost
    r.cout = []
    r.step(60)
    reg = [i for i in r.incidents() if i["kind"] == "regional_spoof"]
    assert len(reg) == 1                                         # rebuilt from live alerts, not duplicated


def test_correlator_car_table_is_bounded(monkeypatch):
    monkeypatch.setattr(C, "MAX_CARS", 30)
    cor = C.Correlator({}, log=lambda s: None)
    for i in range(500):
        cor.process({"type": "vehicle_state", "vehicle_id": f"F{i}", "lat": 18.5, "lon": 73.8, "labels": []},
                    1_800_000_000.0 + i * 0.01)
    assert len(cor.cars) <= 30
