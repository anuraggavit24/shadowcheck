"""
ShadowCheck fleet correlator.

Reads the detector's output stream (vehicle_state, alert, challenge_result, device_reset) and
looks across the fleet:

  incidents      cars attacked at about the same time and place become ONE incident.
                 regional_spoof : 2+ cars -> estimated transmitter area (the victims' last
                                  trusted positions) and whether their reported positions
                                  "collapse" onto one point (one transmitter, many victims -
                                  the Crowd-GPS-Sec / Tippenhauer observation)
                 single_spoof   : one car, nearby healthy cars unaffected (isolated)
                 suspected_jamming : 2+ nearby cars lose their GPS fix together - a single
                                  car losing fix stays a receiver fault for maintenance
  witnesses      healthy cars (good sensor health, no labels) near the zone that see nothing:
                 the median of HEALTHY neighbours decides, so one broken car can't sway it
  label upgrade  a GPS-type sensor_fault on a car that is later confirmed as attacked becomes
                 the start of the attack incident (time-to-correct-label is reported)
  handover check when a car changes serving cell, its reported position must be plausible for
                 BOTH the old and the new cell - a spoofed track hands over in the wrong place
  reports        incident report text: template always; an LLM writes it when LLM_API_KEY is
                 set (in the background, template fallback). Cost scales with incidents, not cars.

Pure logic like the detector: Correlator.process(event, now) -> list of events. Never raises.
"""

import json
import math
import os
import queue
import threading
import time
import urllib.request
import uuid
from collections import deque

ZONE_LINK_M = 3000.0        # victims within this of each other can share one transmitter
ONSET_WINDOW_S = 120.0      # ... and started within this of each other
WITNESS_EXTRA_M = 2000.0    # healthy cars within zone radius + this are witnesses
CLOSE_AFTER_S = 30.0        # incident closes this long after its last member cleared
UPDATE_EVERY_S = 15.0       # open incidents are re-published at most this often
GOOD_TRUST = 0.7
GOOD_HEALTH = 0.8
FAULT_MEMORY_S = 600.0      # a fault this recent can be upgraded to the attack
GPS_FAULT_SIGNALS = {"dr_residual", "speed_mismatch", "tower_mismatch", "off_road",
                     "altitude_mismatch", "gps_frozen", "engine_vs_gps"}
HANDOVER_SLACK = 1.3
MAX_CARS = int(os.getenv("CORRELATOR_MAX_CARS", "5000"))
CAR_IDLE_S = 1800.0        # old cell may be a little out of range at the moment of handover


def haversine(lat1, lon1, lat2, lon2):
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * 6371000.0 * math.asin(math.sqrt(min(1.0, a)))


def _num(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def _centroid(points):
    return (sum(p[0] for p in points) / len(points), sum(p[1] for p in points) / len(points))


class Car:
    __slots__ = ("vid", "lat", "lon", "ts", "trust", "health", "labels", "tower", "good",
                 "alerts", "faults", "challenges", "evidence", "reset_suspicious", "good_hist")

    def __init__(self, vid):
        self.vid = vid
        self.lat = self.lon = None
        self.ts = 0.0
        self.trust = 1.0
        self.health = 1.0
        self.labels = []
        self.tower = None
        self.good = None             # (lat, lon, t) last trusted position
        self.good_hist = deque(maxlen=150)   # trusted positions, one per ~4 s, last ~10 min
        self.alerts = {}             # label -> {"alert_id", "since", "signals"}
        self.faults = deque(maxlen=10)   # past sensor_fault episodes (alert_id, since, until, signals)
        self.challenges = deque(maxlen=10)
        self.evidence = deque(maxlen=20)
        self.reset_suspicious = False


class Correlator:
    def __init__(self, towers, log=print, llm_key=None, llm_model=None, llm_url=None):
        self.towers = towers                  # tower_id -> (lat, lon, range_m)
        self.log = log
        self.cars = {}
        self.incidents = {}                   # incident_id -> record
        self.upgraded = set()                 # (fault_alert_id, attack_alert_id)
        self.last_sweep = 0.0
        self.llm_key = llm_key if llm_key is not None else os.getenv("LLM_API_KEY", "")
        self.llm_model = llm_model or os.getenv("LLM_MODEL", "claude-haiku-5-5")
        self.llm_url = llm_url or os.getenv("LLM_URL", "https://api.anthropic.com/v1/messages")
        self.reports = queue.Queue()          # finished LLM reports, drained on the next call
        self.stats = {"in": 0, "incidents": 0, "upgrades": 0, "handover_checks": 0,
                      "handover_failed": 0, "reports": 0, "llm_reports": 0, "errors": 0}

    # ---------------------------------------------------------------- public
    def process(self, ev, now):
        try:
            return self._process(ev, now)
        except Exception as exc:              # noqa: BLE001 - never stop the stream
            self.stats["errors"] += 1
            if self.stats["errors"] <= 5:
                self.log(f"[correlator] error: {type(exc).__name__}: {exc}")
            return []

    def _process(self, ev, now):
        out = self._drain_reports()
        if not isinstance(ev, dict):
            return out
        typ = ev.get("type")
        vid = ev.get("vehicle_id")
        if typ not in ("vehicle_state", "alert", "challenge_result", "device_reset") or \
                not isinstance(vid, str):
            return out
        self.stats["in"] += 1
        car = self.cars.get(vid)
        if car is None:
            if len(vid) > 32:
                return out
            if len(self.cars) >= MAX_CARS:
                idle = [v for v, c in self.cars.items() if now - (c.ts or 0) > CAR_IDLE_S and not c.alerts]
                if not idle:
                    self.stats["cars_refused"] = self.stats.get("cars_refused", 0) + 1
                    return out
                del self.cars[idle[0]]
            car = self.cars[vid] = Car(vid)
        if typ == "vehicle_state":
            out += self._on_state(car, ev, now)
        elif typ == "alert":
            out += self._on_alert(car, ev, now)
        elif typ == "challenge_result":
            car.challenges.append({"result": ev.get("result"), "detail": ev.get("detail"), "t": now})
        elif typ == "device_reset" and ev.get("suspicious"):
            car.reset_suspicious = True
            car.evidence.append({"t": now, "what": "device reset while under suspicion"})
        if now - self.last_sweep >= 5.0:
            self.last_sweep = now
            out += self._sweep(now)
        return out

    # ---------------------------------------------------------------- inputs
    def _on_state(self, car, ev, now):
        out = []
        lat, lon = ev.get("lat"), ev.get("lon")
        if not (_num(lat) and _num(lon)):
            return out
        tower = ev.get("tower_id") if isinstance(ev.get("tower_id"), str) else None
        if car.tower and tower and tower != car.tower and car.lat is not None:
            out += self._handover(car, car.tower, tower, float(lat), float(lon), now)
        car.lat, car.lon, car.ts = float(lat), float(lon), now
        car.tower = tower or car.tower
        car.trust = float(ev["trust"]) if _num(ev.get("trust")) else car.trust
        car.health = float(ev["health"]) if _num(ev.get("health")) else car.health
        car.labels = [x for x in (ev.get("labels") or []) if isinstance(x, str)]
        if not car.labels and car.trust >= GOOD_TRUST and not ev.get("gps_degraded"):
            car.good = (car.lat, car.lon, now)
            if not car.good_hist or now - car.good_hist[-1][2] >= 4.0:
                car.good_hist.append(car.good)
        return out

    def _on_alert(self, car, ev, now):
        out = []
        label, state = ev.get("label"), ev.get("state")
        if not isinstance(label, str):
            return out
        sigs = [s for s in (ev.get("signals_triggered") or []) if isinstance(s, str)]
        since = ev.get("active_since") / 1000.0 if _num(ev.get("active_since")) else now
        if state == "active":
            rec = car.alerts.get(label)
            if rec is None or rec["alert_id"] != ev.get("alert_id"):
                car.alerts[label] = {"alert_id": ev.get("alert_id"), "since": since, "signals": set(sigs)}
            else:
                rec["signals"] |= set(sigs)
            if label == "suspected_attack":
                out += self._maybe_upgrade(car, car.alerts[label], now)
        elif state == "cleared":
            rec = car.alerts.pop(label, None)
            if rec and label == "sensor_fault":
                car.faults.append({**rec, "until": now})
        return out

    # ---------------------------------------------------------------- label upgrade
    def _maybe_upgrade(self, car, attack, now):
        """A GPS-type fault that began BEFORE the attack (within FAULT_MEMORY_S) was the attack's
        first sign: re-attribute it, once per fault episode."""
        out = []
        cands = list(car.faults)
        if "sensor_fault" in car.alerts:
            cands.append({**car.alerts["sensor_fault"], "until": now})
        for f in sorted(cands, key=lambda f: f["since"]):
            fid = f["alert_id"]
            if fid in self.upgraded or f["since"] > attack["since"] + 1.0:
                continue
            if attack["since"] - f["until"] > FAULT_MEMORY_S:
                continue
            if not (f["signals"] & GPS_FAULT_SIGNALS):
                continue                            # e.g. a tyre leak is not part of a GPS attack
            self.upgraded.add(fid)
            self.stats["upgrades"] += 1
            out.append({"msg_id": str(uuid.uuid4()), "type": "label_upgrade", "source": "shadowcheck-correlator",
                        "vehicle_id": car.vid, "ts": int(now * 1000),
                        "from_label": "sensor_fault", "to_label": "suspected_attack",
                        "from_alert_id": fid, "to_alert_id": attack["alert_id"],
                        "incident_start": int(f["since"] * 1000),
                        "upgraded_after_s": round(max(0.0, attack["since"] - f["since"]), 1),
                        "reason": "the GPS disagreement first sent to maintenance was the start of this attack"})
        return out

    # ---------------------------------------------------------------- handover
    def _handover(self, car, old, new, lat, lon, now):
        to, tn = self.towers.get(old), self.towers.get(new)
        if not to or not tn:
            return []
        self.stats["handover_checks"] += 1
        d_old, d_new = haversine(lat, lon, to[0], to[1]), haversine(lat, lon, tn[0], tn[1])
        ok = d_new <= tn[2] and d_old <= to[2] * HANDOVER_SLACK
        if ok:
            return []
        self.stats["handover_failed"] += 1
        why = (f"handover {old} -> {new} reported {d_old / 1000:.1f} km from the old cell and "
               f"{d_new / 1000:.1f} km from the new one")
        car.evidence.append({"t": now, "what": why})
        return [{"msg_id": str(uuid.uuid4()), "type": "fleet_evidence", "source": "shadowcheck-correlator",
                 "vehicle_id": car.vid, "ts": int(now * 1000), "kind": "handover_mismatch", "detail": why}]

    # ---------------------------------------------------------------- incidents
    def _anchor(self, car, since=None):
        """Best guess of where the car really is: the last trusted fix from BEFORE the incident
        started (the first seconds of a spoof can still look trusted), else serving cell, else report."""
        if since is not None:
            for lat, lon, t in reversed(car.good_hist):
                if t <= since - 10.0:
                    return lat, lon
        elif car.good:
            return car.good[0], car.good[1]
        t = self.towers.get(car.tower) if car.tower else None
        if t:
            return t[0], t[1]
        return car.lat, car.lon

    def _clusters(self, members):
        """Single-linkage clustering on anchor distance and onset time."""
        groups = []
        for vid, since in members:
            car = self.cars[vid]
            a = self._anchor(car, since)
            if a[0] is None:
                continue
            placed = None
            for g in groups:
                if any(haversine(a[0], a[1], b[0], b[1]) <= ZONE_LINK_M and abs(since - s) <= ONSET_WINDOW_S
                       for _, b, s in g):
                    if placed is None:
                        g.append((vid, a, since))
                        placed = g
                    else:                       # bridges two groups: merge
                        placed.extend(g)
                        g.clear()
            groups = [g for g in groups if g]
            if placed is None:
                groups.append([(vid, a, since)])
        return groups

    def _sweep(self, now):
        out = []
        attacked = [(c.vid, c.alerts["suspected_attack"]["since"]) for c in self.cars.values()
                    if "suspected_attack" in c.alerts]
        jammed = [(c.vid, c.alerts["sensor_fault"]["since"]) for c in self.cars.values()
                  if "sensor_fault" in c.alerts and "gps_dropout" in c.alerts["sensor_fault"]["signals"]]
        seen = set()
        for kind_base, members in (("spoof", attacked), ("jam", jammed)):
            for g in self._clusters(members):
                vids = sorted(v for v, _, _ in g)
                if kind_base == "jam" and len(vids) < 2:
                    continue                    # one car losing fix: receiver fault, not jamming
                if kind_base == "jam" and self._healthy_inside(g, now) >= max(2, len(vids)):
                    # a jammer silences every receiver in its range: at least as many healthy cars
                    # INSIDE the area as victims means coincident receiver faults, not jamming
                    self.stats["jam_vetoed"] = self.stats.get("jam_vetoed", 0) + 1
                    continue
                kind = ("regional_spoof" if len(vids) >= 2 else "single_spoof") if kind_base == "spoof" \
                    else "suspected_jamming"
                inc = self._match(kind, vids)
                out += self._update(inc, kind, g, now)
                seen.add(inc["incident_id"])
        for iid, inc in list(self.incidents.items()):
            if iid in seen:
                continue
            if inc["state"] != "closed" and now - inc["last_active"] >= CLOSE_AFTER_S:
                inc["state"] = "closed"
                inc["closed_at"] = now
                out.append(self._incident_event(inc, now))
                out += self._report(inc, now)
            if inc["state"] == "closed" and now - inc.get("closed_at", now) > 600:
                del self.incidents[iid]
        return out

    def _healthy_inside(self, group, now):
        anchors = [a for _, a, _ in group]
        c = _centroid(anchors)
        radius = max([haversine(c[0], c[1], a[0], a[1]) for a in anchors] + [0.0]) + 300.0
        vids = {v for v, _, _ in group}
        n = 0
        for car in self.cars.values():
            if car.vid in vids or car.lat is None or now - car.ts > 30 or car.labels:
                continue
            if car.health >= GOOD_HEALTH and haversine(c[0], c[1], car.lat, car.lon) <= radius:
                n += 1
        return n

    def _match(self, kind, vids):
        for inc in self.incidents.values():
            if inc["state"] != "closed" and inc["kind_base"] == kind.split("_")[-1] and set(vids) & set(inc["vehicles"]):
                return inc
        iid = str(uuid.uuid4())
        inc = self.incidents[iid] = {"incident_id": iid, "kind_base": kind.split("_")[-1], "kind": kind,
                                     "vehicles": [], "all_vehicles": set(), "state": "new",
                                     "opened_at": None, "last_emit": 0.0, "last_active": 0.0}
        self.stats["incidents"] += 1
        return inc

    def _update(self, inc, kind, group, now):
        vids = sorted(v for v, _, _ in group)
        changed = vids != inc["vehicles"] or kind != inc["kind"] or inc["state"] == "new"
        inc["all_vehicles"] |= set(vids)
        if kind == "single_spoof" and len(inc["all_vehicles"]) >= 2:
            kind = "regional_spoof"                  # it was regional; one victim recovering first
        inc["kind"] = kind                           # doesn't make it a single-car incident
        inc["vehicles"] = vids
        inc["last_active"] = now
        inc["started_at"] = min([s for _, _, s in group] + ([inc["started_at"]] if "started_at" in inc else []))
        anchors = [a for _, a, _ in group]
        c = _centroid(anchors)
        radius = max([haversine(c[0], c[1], a[0], a[1]) for a in anchors] + [0.0]) + 500.0
        inc["center"], inc["radius_m"] = c, radius
        # reported positions collapsing onto one point = one transmitter feeding many receivers
        rep = [(self.cars[v].lat, self.cars[v].lon) for v in vids if self.cars[v].lat is not None]
        if len(rep) >= 2 and len(anchors) >= 2:
            rc = _centroid(rep)
            rep_spread = max(haversine(rc[0], rc[1], p[0], p[1]) for p in rep)
            anc_spread = max(haversine(c[0], c[1], a[0], a[1]) for a in anchors)
            if anc_spread > 300 and rep_spread < 0.35 * anc_spread:
                inc["collapsed"] = True              # once seen, it stays part of the record
                inc["reported_center"] = rc
        inc.setdefault("collapsed", False)
        inc.setdefault("reported_center", None)
        # witnesses: healthy, unlabelled cars near the zone
        wit = []
        for car in self.cars.values():
            if car.vid in vids or car.lat is None or now - car.ts > 30:
                continue
            if car.labels or car.health < GOOD_HEALTH or car.trust < GOOD_TRUST:
                continue
            if haversine(c[0], c[1], car.lat, car.lon) <= radius + WITNESS_EXTRA_M:
                wit.append(car.vid)
        inc["witnesses"] = sorted(wit)
        if inc["state"] == "new":
            inc["state"] = "open"
            inc["opened_at"] = now
        if changed or now - inc["last_emit"] >= UPDATE_EVERY_S:
            inc["last_emit"] = now
            return [self._incident_event(inc, now)]
        return []

    def _evidence(self, inc):
        lines = []
        for v in sorted(inc["all_vehicles"]):
            car = self.cars.get(v)
            if not car:
                continue
            sig = set()
            for rec in car.alerts.values():
                sig |= rec["signals"]
            fails = [c for c in car.challenges if c["result"] == "failed"]
            parts = []
            if sig:
                parts.append(", ".join(sorted(sig)))
            if fails:
                parts.append(f"{len(fails)} failed challenge(s): {fails[-1]['detail']}")
            if car.reset_suspicious:
                parts.append("device reset while under suspicion")
            parts += [e["what"] for e in list(car.evidence)[-2:]]
            if parts:
                lines.append(f"{v}: " + "; ".join(parts))
        return lines

    def _incident_event(self, inc, now):
        c = inc["center"]
        return {"msg_id": str(uuid.uuid4()), "type": "incident", "source": "shadowcheck-correlator",
                "incident_id": inc["incident_id"], "kind": inc["kind"], "state": inc["state"],
                "vehicle_id": inc["vehicles"][0] if inc["vehicles"] else None,
                "vehicles": inc["vehicles"], "all_vehicles": sorted(inc["all_vehicles"]),
                "witnesses": inc["witnesses"], "ts": int(now * 1000),
                "started_at": int(inc["started_at"] * 1000),
                "center": {"lat": round(c[0], 6), "lon": round(c[1], 6)},
                "radius_m": round(inc["radius_m"]),
                "collapsed": inc["collapsed"],
                "reported_center": ({"lat": round(inc["reported_center"][0], 6),
                                     "lon": round(inc["reported_center"][1], 6)}
                                    if inc.get("reported_center") else None),
                "summary": self._summary(inc), "evidence": self._evidence(inc)}

    @staticmethod
    def _summary(inc):
        n, w = len(inc["all_vehicles"]), len(inc["witnesses"])
        if inc["kind"] == "regional_spoof":
            s = f"{n} cars spoofed together: one transmitter, probably inside the marked area"
            if inc["collapsed"]:
                s += "; their reported positions collapsed onto one point"
        elif inc["kind"] == "single_spoof":
            s = "one car spoofed; nearby healthy cars are unaffected (isolated, on-board or close-range spoofer)"
        else:
            s = f"{n} nearby cars lost GPS together: suspected jamming, not individual receiver faults"
        if w:
            s += f"; {w} healthy witness car(s) nearby see nothing unusual"
        return s

    # ---------------------------------------------------------------- reports
    def _template(self, inc):
        fmt = lambda t: time.strftime("%H:%M:%S", time.gmtime(t)) + " UTC"     # noqa: E731
        c = inc["center"]
        title = {"regional_spoof": "Regional GPS spoofing", "single_spoof": "Single-vehicle GPS spoofing",
                 "suspected_jamming": "Suspected GPS jamming"}[inc["kind"]]
        lines = [f"{title} - incident {inc['incident_id'][:8]}",
                 f"Vehicles: {', '.join(sorted(inc['all_vehicles']))}",
                 f"From {fmt(inc['started_at'])} to {fmt(inc.get('closed_at', time.time()))}",
                 f"Estimated area: {c[0]:.5f}, {c[1]:.5f} (radius about {inc['radius_m'] / 1000:.1f} km)",
                 f"Assessment: {self._summary(inc)}."]
        ev = self._evidence(inc)
        if ev:
            lines.append("Evidence:")
            lines += [f"  - {e}" for e in ev]
        if inc["witnesses"]:
            lines.append(f"Witnesses (healthy, unaffected): {', '.join(inc['witnesses'])}")
        lines.append("Recommended action: " + {
            "regional_spoof": "treat positions from these vehicles as untrusted for the incident window; "
                              "notify drivers; report the area to the authorities.",
            "single_spoof": "contact the driver; inspect the vehicle for an on-board or nearby transmitter; "
                            "do not bill or geofence on its positions for the incident window.",
            "suspected_jamming": "expect GPS loss in this area; rely on dead reckoning and cell data; "
                                 "report the area."}[inc["kind"]])
        lines.append("Measured on simulated data; positions estimated from the last trusted fixes.")
        return "\n".join(lines)

    def _report(self, inc, now):
        text = self._template(inc)
        self.stats["reports"] += 1
        out = [self._report_event(inc, text, "template", now)]
        if self.llm_key:
            threading.Thread(target=self._llm, args=(inc["incident_id"], text), daemon=True).start()
        return out

    def _llm(self, iid, facts):
        prompt = ("Rewrite this GPS security incident as a short report for a fleet operations manager: "
                  "three short paragraphs (what happened, evidence, what to do). Use only these facts, "
                  "keep every vehicle id and number, add nothing:\n\n" + facts)
        body = json.dumps({"model": self.llm_model, "max_tokens": 500,
                           "messages": [{"role": "user", "content": prompt}]}).encode()
        req = urllib.request.Request(self.llm_url, data=body, headers={
            "content-type": "application/json", "x-api-key": self.llm_key, "anthropic-version": "2023-06-01"})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                data = json.loads(r.read())
            text = "".join(b.get("text", "") for b in data.get("content", []) if isinstance(b, dict))
            if text.strip():
                self.reports.put((iid, text.strip()))
        except Exception as exc:              # noqa: BLE001 - template already published
            self.log(f"[correlator] LLM report failed, template kept: {type(exc).__name__}")

    def _drain_reports(self):
        out = []
        while True:
            try:
                iid, text = self.reports.get_nowait()
            except queue.Empty:
                return out
            inc = self.incidents.get(iid)
            if inc:
                self.stats["llm_reports"] += 1
                out.append(self._report_event(inc, text, "llm", time.time()))

    @staticmethod
    def _report_event(inc, text, generator, now):
        return {"msg_id": str(uuid.uuid4()), "type": "incident_report", "source": "shadowcheck-correlator",
                "incident_id": inc["incident_id"], "vehicle_id": inc["vehicles"][0] if inc["vehicles"] else None,
                "kind": inc["kind"], "ts": int(now * 1000), "generator": generator, "text": text}
