"""
ShadowCheck dashboard bridge.

Reads the detector + correlator output topic from Condense Kafka and pushes it to browsers over
a WebSocket. Serves the dashboard page and the phone attack console.

- Kafka credentials stay on this server; the browser never sees them.
- The WebSocket is read-only: anything a browser sends is ignored.
- The attack console (/console) only works when CONSOLE_PIN is set. Commands are allow-listed,
  rate-limited per client, and wrong PINs lock the client out for a while. Accepted commands are
  published to CONTROL_TOPIC, which the fleet simulator reads.
- Every incoming message goes through normalize(), which reads ShadowCheck's message types.

Run locally:
    pip install -r requirements.txt
    set the KAFKA_* variables (see .env.example), then:
    uvicorn bridge:app --host 0.0.0.0 --port 8080

Try the UI without Kafka:
    DEMO_FEED=1 uvicorn bridge:app --port 8080      (clearly labelled demo data)
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import math
import os
import random
import re
import threading
import time
import uuid
from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

log = logging.getLogger("shadowcheck.dashboard")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

# ---------------------------------------------------------------- configuration
# KAFKA_BOOTSTRAP_SERVERS is accepted too, so all apps can share one set of variable names.
KAFKA_BOOTSTRAP = os.environ.get("KAFKA_BOOTSTRAP") or os.environ.get("KAFKA_BOOTSTRAP_SERVERS", "")
KAFKA_USERNAME = os.environ.get("KAFKA_USERNAME", "")
KAFKA_PASSWORD = os.environ.get("KAFKA_PASSWORD", "")
KAFKA_SECURITY_PROTOCOL = os.environ.get("KAFKA_SECURITY_PROTOCOL", "SASL_PLAINTEXT")
KAFKA_SASL_MECHANISM = os.environ.get("KAFKA_SASL_MECHANISM", "SCRAM-SHA-512")
KAFKA_CA_FILE = os.environ.get("KAFKA_CA_FILE", "")
ALERTS_TOPIC = os.environ.get("ALERTS_TOPIC", "team-sentinel_shadowcheck-alerts")
CONTROL_TOPIC = os.environ.get("CONTROL_TOPIC", "")
# Reads only new messages and never commits: the dashboard shows live state, not history.
# Condense requires the team-sentinel_ prefix on consumer groups.
GROUP_ID = os.environ.get("KAFKA_GROUP_ID") or f"team-sentinel_shadowcheck-dashboard-{uuid.uuid4().hex[:8]}"
DEMO_FEED = os.environ.get("DEMO_FEED", "0") == "1"
CONSOLE_PIN = os.environ.get("CONSOLE_PIN", "")
TRAIL_POINTS = int(os.environ.get("TRAIL_POINTS", "90"))
RECENT_CLEARED = int(os.environ.get("RECENT_CLEARED", "30"))
RECENT_EVENTS = int(os.environ.get("RECENT_EVENTS", "30"))
STATIC_DIR = Path(__file__).parent / "static"
WORLD_DIR = Path(os.environ.get("WORLD_DIR") or (Path(__file__).parent.parent / "data" / "world"))
# Optional viewer token. Unset = public dashboard (hackathon demo: judges open the link). Set it for
# anything real: the page then needs ?token=... and the WebSocket refuses connections without it.
VIEW_TOKEN = os.environ.get("VIEW_TOKEN", "")
MAX_WS_CLIENTS = int(os.environ.get("MAX_WS_CLIENTS", "100"))
ALLOWED_ORIGINS = {o.strip().rstrip("/") for o in os.environ.get("ALLOWED_ORIGINS", "").split(",") if o.strip()}
# Behind Condense's ingress the proxy appends the real client address to X-Forwarded-For. Without a
# proxy that header is attacker-controlled, so it is only trusted when TRUST_PROXY=1 (the default
# matches the Condense deployment; set 0 when the bridge is reachable directly).
TRUST_PROXY = os.environ.get("TRUST_PROXY", "1") == "1"
MAX_VEHICLES = int(os.environ.get("DASH_MAX_VEHICLES", "500"))
MAX_TICKETS = 200
STALE_S = 15.0
SAFE_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,32}$")

# message types on the topic that the screen does not use
IGNORED_TYPES = {"challenge", "challenge_response", "telemetry", "trusted_location", "quarantine",
                 "audit_request"}
LABEL_RANK = ("suspected_attack", "sensor_fault", "data_quality")

# ---------------------------------------------------------------- normalisation


def _get(d: Any, path: str) -> Any:
    cur = d
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def first(d: dict, *paths: str) -> Any:
    for p in paths:
        v = _get(d, p)
        if v is not None:
            return v
    return None


def _num(v: Any) -> Optional[float]:
    if isinstance(v, bool):
        return None
    try:
        f = float(v)
    except (TypeError, ValueError, OverflowError):
        return None
    return f if math.isfinite(f) else None


def _secs(v: Any) -> Optional[float]:
    """Epoch seconds from seconds or milliseconds."""
    f = _num(v)
    if f is None or f <= 0:
        return None
    return f / 1000.0 if f > 1e12 else f


def _kmh(m: dict, kmh_paths: tuple, mps_paths: tuple) -> Optional[float]:
    v = _num(first(m, *kmh_paths))
    if v is not None:
        return v
    v = _num(first(m, *mps_paths))
    return v * 3.6 if v is not None else None


def _strs(v: Any, n: int = 12, size: int = 200) -> list[str]:
    if isinstance(v, str):
        return [v[:size]]
    if isinstance(v, dict):
        v = list(v.keys())
    return [str(x)[:size] for x in (v if isinstance(v, list) else []) if isinstance(x, (str, int))][:n]


def _str(v: Any, size: int = 200) -> Optional[str]:
    return v[:size] if isinstance(v, str) else None


def _point(v: Any) -> Optional[dict]:
    if isinstance(v, dict):
        lat, lon = _num(v.get("lat")), _num(v.get("lon"))
        if lat is not None and lon is not None and -90 <= lat <= 90 and -180 <= lon <= 180:
            return {"lat": lat, "lon": lon}
    return None


def kind_of(m: dict) -> str:
    k = str(first(m, "type", "kind", "msg_type", "message_type", "event") or "").lower()
    if k in IGNORED_TYPES:
        return "ignore"
    for name in ("incident_report", "incident", "label_upgrade", "challenge_result", "fleet_evidence",
                 "maintenance_ticket", "trip_audit", "ground_truth"):
        if k == name:
            return name
    if "reset" in k:
        return "reset"
    if "alert" in k:
        return "alert"
    if "state" in k:
        return "state"
    if first(m, "lat", "gps.lat", "position.lat", "pos.lat") is not None:
        return "state"
    return "alert" if ("reasons" in m or "alert_id" in m) else "state"


def normalize(m: dict) -> Optional[dict]:
    """Map one ShadowCheck message to the dashboard's internal shape. Returns None if unusable."""
    kind = kind_of(m)
    if kind == "ignore":
        return {"kind": "ignore"}
    ts = _secs(first(m, "ts", "timestamp", "time", "server_ts", "event_ts")) or time.time()

    if kind in ("incident", "incident_report"):
        iid = _str(m.get("incident_id"), 64)
        if not iid:
            return None
        if kind == "incident_report":
            return {"kind": "report", "incident_id": iid, "text": _str(m.get("text"), 6000) or "",
                    "generator": _str(m.get("generator"), 16) or "template", "ts": ts}
        return {"kind": "incident", "incident_id": iid,
                "type": _str(m.get("kind"), 32) or "incident",
                "state": _str(m.get("state"), 16) or "open",
                "vehicles": _strs(m.get("vehicles"), 30, 32), "all_vehicles": _strs(m.get("all_vehicles"), 30, 32),
                "witnesses": _strs(m.get("witnesses"), 30, 32),
                "center": _point(m.get("center")), "radius_m": _num(m.get("radius_m")),
                "collapsed": bool(m.get("collapsed")), "reported_center": _point(m.get("reported_center")),
                "summary": _str(m.get("summary"), 400) or "", "evidence": _strs(m.get("evidence"), 30, 300),
                "started_at": _secs(m.get("started_at")) or ts, "ts": ts}

    vid = first(m, "vehicle_id", "vehicle", "vid", "car_id", "device_id", "id")
    if not isinstance(vid, (str, int)) or isinstance(vid, bool) or str(vid).strip() == "":
        return None
    vid = str(vid).strip()
    if not SAFE_ID.match(vid):
        return None                                  # odd / oversized / HTML-ish ids never reach the page

    if kind == "label_upgrade":
        return {"kind": "upgrade", "vehicle": vid, "from_alert_id": _str(m.get("from_alert_id"), 64),
                "to_alert_id": _str(m.get("to_alert_id"), 64), "after_s": _num(m.get("upgraded_after_s")),
                "reason": _str(m.get("reason")) or "", "ts": ts}
    if kind == "maintenance_ticket":
        tid = _str(m.get("ticket_id"), 64)
        if not tid:
            return None
        return {"kind": "ticket", "vehicle": vid, "ticket_id": tid, "state": _str(m.get("state"), 16) or "open",
                "fault": _str(m.get("fault"), 40) or "", "component": _str(m.get("component"), 60) or "",
                "severity": _str(m.get("severity"), 12) or "", "action": _str(m.get("action"), 200) or "",
                "evidence": _str(m.get("evidence"), 300) or "",
                "excluded": _strs(m.get("excluded_from_security_checks"), 8, 16),
                "opened_at": _secs(m.get("opened_at")) or ts, "ts": ts}
    if kind == "trip_audit":
        def row(r):
            if not isinstance(r, dict):
                return None
            return {k: (r.get(k) if isinstance(r.get(k), (int, float)) and not isinstance(r.get(k), bool)
                        and math.isfinite(r.get(k)) else _str(r.get(k), 120))
                    for k in ("feature", "expected", "measured", "unit", "z", "band", "note")}
        segs = []
        for sg in (m.get("segments") or [])[:6] if isinstance(m.get("segments"), list) else []:
            if not isinstance(sg, dict):
                continue
            ho = sg.get("handover") if isinstance(sg.get("handover"), dict) else None
            segs.append({"from_cell": _str(sg.get("from_cell"), 40), "to_cell": _str(sg.get("to_cell"), 40),
                         "seconds": _num(sg.get("seconds")),
                         "rows": [x for x in (row(r) for r in (sg.get("rows") or [])[:10]) if x],
                         "handover": ({"spot": _point(ho.get("spot")), "gps": _point(ho.get("gps")),
                                       "band": _str(ho.get("band"), 12), "z": _num(ho.get("z"))} if ho else None)})
        tri = m.get("trilateration") if isinstance(m.get("trilateration"), dict) else None
        feats = m.get("features") if isinstance(m.get("features"), dict) else {}
        return {"kind": "audit", "vehicle": vid, "audit_id": _str(m.get("audit_id"), 64) or "",
                "trigger": _str(m.get("trigger"), 16) or "", "verdict": _str(m.get("verdict"), 24) or "",
                "diagnosis": _str(m.get("diagnosis"), 32) or "", "summary": _str(m.get("summary"), 300) or "",
                "features": {str(k)[:24]: _str(v, 12) for k, v in list(feats.items())[:12] if isinstance(v, str)},
                "totals": [x for x in (row(r) for r in (m.get("totals") or [])[:12]) if x]
                if isinstance(m.get("totals"), list) else [],
                "segments": segs,
                "tri_points": [{"gps": _point(p.get("gps")), "cells": _point(p.get("cells"))}
                               for p in (tri.get("points") or [])[:6] if isinstance(p, dict)] if tri else [],
                "hash": _str((m.get("chain") or {}).get("hash") if isinstance(m.get("chain"), dict) else None, 80),
                "ts": ts}
    if kind == "ground_truth":
        lat, lon = _num(m.get("lat")), _num(m.get("lon"))
        if lat is None or lon is None:
            return None
        return {"kind": "truth", "vehicle": vid, "lat": lat, "lon": lon, "spoofing": bool(m.get("spoofing")),
                "arrived": bool(m.get("arrived")), "ts": ts}
    if kind == "challenge_result":
        return {"kind": "challenge", "vehicle": vid, "result": _str(m.get("result"), 16) or "?",
                "trigger": _str(m.get("trigger"), 24) or "", "detail": _str(m.get("detail"), 300) or "", "ts": ts}
    if kind == "fleet_evidence":
        return {"kind": "evidence", "vehicle": vid, "what": _str(m.get("kind"), 32) or "",
                "detail": _str(m.get("detail"), 300) or "", "ts": ts}
    if kind == "reset":
        return {"kind": "event", "event": "device_reset", "vehicle": vid,
                "event_id": str(first(m, "msg_id") or f"{vid}:reset:{ts}")[:64],
                "suspicious": bool(first(m, "suspicious") or False),
                "reason": str(first(m, "reason") or "reset")[:40],
                "open_alerts": _strs(m.get("open_alerts"), 6, 40), "ts": ts}
    if kind == "alert":
        label = str(first(m, "label", "category", "classification", "alert_type") or "unknown")[:40]
        return {"kind": "alert", "vehicle": vid,
                "alert_id": str(first(m, "alert_id", "incident_id", "uid") or f"{vid}:{label}")[:64],
                "label": label,
                "state": str(first(m, "state", "status", "phase", "lifecycle") or "active").lower()[:16],
                "confidence": _num(first(m, "confidence", "conf", "score")),
                "peak": _num(first(m, "peak_confidence")),
                "reasons": _strs(first(m, "signals_triggered", "reasons", "evidence", "signals", "checks")),
                "summary": str(first(m, "reason", "summary", "description") or "")[:300],
                "ttd_s": _num(first(m, "time_to_detect_s", "ttd_s", "detect_latency_s")),
                "ts": ts, "first_ts": _secs(first(m, "active_since", "first_ts", "started_at")) or ts}

    labels = m.get("labels") if isinstance(m.get("labels"), list) else []
    status = next((lab for lab in LABEL_RANK if lab in labels), None) or \
        first(m, "status", "label", "classification", "health")
    tower = first(m, "tower_id", "cell.tower_id", "cell.id")
    ch = m.get("challenge") if isinstance(m.get("challenge"), dict) else None
    return {
        "kind": "state", "vehicle": vid,
        "route": str(first(m, "route_id") or "")[:16] or None,
        "lat": _num(first(m, "lat", "gps.lat", "position.lat", "pos.lat")),
        "lon": _num(first(m, "lon", "lng", "gps.lon", "gps.lng", "position.lon", "pos.lon")),
        "status": status if isinstance(status, str) else None,
        "degraded": bool(first(m, "gps_degraded", "degraded", "gps.degraded") or False),
        "degraded_unverified": bool(m.get("gps_degraded_unverified") or False),
        "warmup": bool(first(m, "warmup") or False),
        "gps_speed": _kmh(m, ("gps_speed_kmh", "gps.speed_kmh"), ("gps_speed_mps", "gps.speed_mps")),
        "wheel_speed": _kmh(m, ("wheel_speed_kmh", "can.wheel_speed_kmh"), ("wheel_speed_mps", "can.wheel_speed_mps")),
        "road_dist_m": _num(first(m, "road_dist_m", "world.road_dist_m")),
        "alt_dev_m": _num(first(m, "alt_dev_m", "world.alt_dev_m")),
        "dr_residual_m": _num(first(m, "dr_residual_m")),
        "tower_dist_m": _num(first(m, "tower_dist_m")),
        "clock_dev_ms": _num(first(m, "clock_dev_ms")),
        "cn0": _num(first(m, "cn0_dbhz", "gps.cn0_dbhz", "cn0_mean", "cn0")),
        "hdop": _num(first(m, "hdop", "gps.hdop")),
        "sats": _num(first(m, "sats", "gps.sats", "satellites")),
        "tower": str(tower)[:40] if isinstance(tower, (str, int)) else None,
        "osnma": _str(first(m, "osnma", "gps.osnma"), 24),
        "trust": _num(m.get("trust")), "health": _num(m.get("health")),
        "fuel_l": _num(m.get("fuel_l")), "rpm": _num(m.get("rpm")),
        "challenge": ({"state": _str(ch.get("state"), 16), "detail": _str(ch.get("detail"), 200),
                       "ts": _secs(ch.get("ts"))} if ch else None),
        "signed": m.get("signed") if isinstance(m.get("signed"), bool) else None,
        "excluded": _strs(m.get("excluded_sensors"), 8, 16),
        "cell_err_db": _num(m.get("cell_err_db")),
        "on_structure": bool(first(m, "on_structure") or False),
        "unmapped_road": bool(first(m, "unmapped_road") or False),
        "ts": ts,
    }


# ---------------------------------------------------------------- live state


class Hub:
    def __init__(self) -> None:
        self.vehicles: dict[str, dict] = {}
        self.trails: dict[str, deque] = {}
        self.active: dict[str, dict] = {}
        self.cleared: deque = deque(maxlen=RECENT_CLEARED)
        self.events: deque = deque(maxlen=RECENT_EVENTS)
        self.incidents: dict[str, dict] = {}
        self.reports: dict[str, dict] = {}
        self.upgrades: dict[str, dict] = {}            # from_alert_id -> upgrade
        self.challenges: dict[str, deque] = {}         # vehicle -> recent results
        self.evidence: dict[str, deque] = {}           # vehicle -> recent fleet evidence
        self.launched: dict[str, tuple] = {}           # vehicle -> (time, command) from the console
        self.tickets: dict[str, dict] = {}             # open maintenance tickets
        self.audits: dict[str, deque] = {}             # vehicle -> recent trip audits
        self.truth: dict[str, deque] = {}              # simulator ground truth (judge trip car only)
        self.clients: set[WebSocket] = set()
        self.queue: Optional[asyncio.Queue] = None
        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self.last_msg = 0.0
        self.received = self.rejected = self.ignored = 0
        self.kafka_status = "not started"

    def snapshot(self) -> dict:
        return {"type": "snapshot", "demo": DEMO_FEED, "console": bool(CONSOLE_PIN),
                "vehicles": list(self.vehicles.values()),
                "trails": {k: list(v) for k, v in self.trails.items()},
                "alerts": list(self.active.values()), "cleared": list(self.cleared),
                "events": list(self.events), "incidents": list(self.incidents.values()),
                "reports": list(self.reports.values()), "upgrades": list(self.upgrades.values()),
                "challenges": {k: list(v) for k, v in self.challenges.items()},
                "evidence": {k: list(v) for k, v in self.evidence.items()},
                "tickets": list(self.tickets.values()),
                "audits": {k: list(v) for k, v in self.audits.items()},
                "truth": {k: list(v) for k, v in self.truth.items()},
                "status": self.status()}

    def status(self) -> dict:
        """What the page shows in its status chip: connected / disconnected / demo / stale / no data."""
        age = time.time() - self.last_msg if self.last_msg else None
        if DEMO_FEED:
            state = "demo"
        elif not self.kafka_status.startswith("connected"):
            state = "disconnected"
        elif age is None:
            state = "no_data"
        elif age > STALE_S:
            state = "stale"
        else:
            state = "live"
        return {"state": state, "source": self.kafka_status, "last_msg_age_s": round(age, 1) if age else None}

    def _room_for(self, vid: str) -> bool:
        """Bound per-vehicle state: a flood of new ids evicts the longest-silent vehicle, never grows."""
        if vid in self.vehicles or len(self.vehicles) < MAX_VEHICLES:
            return True
        old = min(self.vehicles, key=lambda v: self.vehicles[v].get("ts") or 0)
        if time.time() - (self.vehicles[old].get("ts") or 0) < 300:
            return False
        for d in (self.vehicles, self.trails, self.challenges, self.evidence, self.audits, self.truth):
            d.pop(old, None)
        return True

    def _caught(self, vid: str, first_ts: float) -> Optional[float]:
        """Seconds from a console launch on this car to its first alert, if it was launched here."""
        launch = self.launched.get(vid)
        if launch and 0 <= first_ts - launch[0] <= 600:
            return round(first_ts - launch[0], 1)
        return None

    def apply(self, n: dict) -> Optional[dict]:
        """Update state with one normalised message; return the delta to broadcast."""
        self.last_msg = time.time()
        self.received += 1
        k = n["kind"]
        if k == "ignore":
            self.ignored += 1
            return None
        if k == "event":
            self.events.appendleft(n)
            return {"type": "event", "e": n}
        if k == "incident":
            prev = self.incidents.get(n["incident_id"])
            if prev is None and n["type"] in ("regional_spoof", "suspected_jamming"):
                n["ttd_s"] = min([t for t in (self._caught(v, n["started_at"]) for v in n["all_vehicles"])
                                  if t is not None], default=None)
            elif prev is not None:
                n["ttd_s"] = prev.get("ttd_s")
            self.incidents[n["incident_id"]] = n
            if len(self.incidents) > 50:                # keep the newest
                for iid in sorted(self.incidents, key=lambda i: self.incidents[i]["ts"])[:-50]:
                    self.incidents.pop(iid, None)
                    self.reports.pop(iid, None)
            return {"type": "incident", "i": n}
        if k == "report":
            self.reports[n["incident_id"]] = n
            return {"type": "report", "r": n}
        if k == "upgrade":
            if n["from_alert_id"]:
                self.upgrades[n["from_alert_id"]] = n
                while len(self.upgrades) > 500:
                    self.upgrades.pop(next(iter(self.upgrades)))
            return {"type": "upgrade", "u": n}
        if "vehicle" in n and not self._room_for(n["vehicle"]):
            self.rejected += 1
            return None
        if k == "ticket":
            if n["state"] in ("resolved", "closed"):
                self.tickets.pop(n["ticket_id"], None)
            else:
                self.tickets[n["ticket_id"]] = n
                if len(self.tickets) > MAX_TICKETS:
                    for tid in sorted(self.tickets, key=lambda t: self.tickets[t]["ts"])[:-MAX_TICKETS]:
                        self.tickets.pop(tid, None)
            return {"type": "ticket", "t": n}
        if k == "audit":
            self.audits.setdefault(n["vehicle"], deque(maxlen=3)).appendleft(n)
            return {"type": "audit", "a": n}
        if k == "truth":
            if n["vehicle"] not in self.truth and len(self.truth) >= 5:
                return None
            self.truth.setdefault(n["vehicle"], deque(maxlen=900)).append(
                [round(n["lat"], 6), round(n["lon"], 6), int(n["spoofing"])])
            return {"type": "truth", "g": n}
        if k == "challenge":
            self.challenges.setdefault(n["vehicle"], deque(maxlen=5)).appendleft(n)
            return {"type": "challenge", "c": n}
        if k == "evidence":
            self.evidence.setdefault(n["vehicle"], deque(maxlen=5)).appendleft(n)
            return {"type": "evidence", "x": n}
        if k == "state":
            self.vehicles[n["vehicle"]] = n
            if n["lat"] is not None and n["lon"] is not None:
                trail = self.trails.setdefault(n["vehicle"], deque(maxlen=TRAIL_POINTS))
                trail.append([round(n["lat"], 6), round(n["lon"], 6)])
            return {"type": "state", "v": n}
        # alert lifecycle: active / repeated keep it open, cleared closes it
        aid = n["alert_id"]
        if n["state"] in ("cleared", "resolved", "closed"):
            self.active.pop(aid, None)
            self.cleared.appendleft(n)
        else:
            prev = self.active.get(aid)
            if prev is None and len(self.active) >= 2000:
                self.rejected += 1
                return None
            if prev and prev.get("first_ts"):
                n["first_ts"] = min(prev["first_ts"], n["first_ts"])
            if n["ttd_s"] is None:
                n["ttd_s"] = prev.get("ttd_s") if prev else self._caught(n["vehicle"], n["first_ts"])
            self.active[aid] = n
        return {"type": "alert", "a": n}

    def push_threadsafe(self, raw: dict) -> None:
        if self.loop and self.queue:
            self.loop.call_soon_threadsafe(self._put, raw)

    def _put(self, raw: dict) -> None:
        try:
            self.queue.put_nowait(raw)
        except asyncio.QueueFull:
            self.rejected += 1

    async def broadcast(self, msg: dict) -> None:
        if not self.clients:
            return
        data = json.dumps(msg, separators=(",", ":"))
        dead = []
        for ws in list(self.clients):
            try:
                await asyncio.wait_for(ws.send_text(data), timeout=2.0)   # a stalled viewer can't block others
            except Exception:  # noqa: BLE001 - client went away or too slow
                dead.append(ws)
        for ws in dead:
            self.clients.discard(ws)


hub = Hub()

# ---------------------------------------------------------------- sources


def _kafka_conf() -> dict:
    conf = {"bootstrap.servers": KAFKA_BOOTSTRAP, "security.protocol": KAFKA_SECURITY_PROTOCOL}
    if "SASL" in KAFKA_SECURITY_PROTOCOL.upper():
        conf.update({"sasl.mechanisms": KAFKA_SASL_MECHANISM, "sasl.username": KAFKA_USERNAME,
                     "sasl.password": KAFKA_PASSWORD})
    if KAFKA_CA_FILE:
        conf["ssl.ca.location"] = KAFKA_CA_FILE
    return conf


def kafka_thread(stop: threading.Event) -> None:
    try:
        from confluent_kafka import Consumer, KafkaError
    except ImportError:
        hub.kafka_status = "confluent-kafka not installed"
        log.error(hub.kafka_status)
        return
    conf = {**_kafka_conf(), "group.id": GROUP_ID, "auto.offset.reset": "latest", "enable.auto.commit": False}

    def on_error(err) -> None:  # broker unreachable, bad credentials, ...
        hub.kafka_status = f"error: {err}"
        log.warning("kafka: %s", err)

    def on_assign(_consumer, partitions) -> None:
        hub.kafka_status = f"connected ({len(partitions)} partition(s))"

    conf["error_cb"] = on_error
    consumer = Consumer(conf)
    consumer.subscribe([ALERTS_TOPIC], on_assign=on_assign)
    hub.kafka_status = "connecting"
    log.info("reading %s as group %s", ALERTS_TOPIC, GROUP_ID)
    try:
        while not stop.is_set():
            msg = consumer.poll(1.0)
            if msg is None:
                continue
            if msg.error():
                if msg.error().code() != KafkaError._PARTITION_EOF:
                    hub.kafka_status = f"error: {msg.error()}"
                    log.warning("kafka: %s", msg.error())
                continue
            if not hub.kafka_status.startswith("connected"):
                hub.kafka_status = "connected"
            try:
                raw = json.loads(msg.value())
            except (ValueError, TypeError, RecursionError):
                hub.rejected += 1
                continue
            if isinstance(raw, dict):
                hub.push_threadsafe(raw)
            else:
                hub.rejected += 1
    finally:
        consumer.close()


def demo_thread(stop: threading.Event) -> None:
    """Fake fleet for trying the UI without Kafka. Never use for the real demo."""
    hub.kafka_status = "demo feed"
    rnd = random.Random(7)
    cars = [{"vid": f"V{i:02d}", "cx": 18.52 + rnd.uniform(-0.08, 0.08), "cy": 73.86 + rnd.uniform(-0.1, 0.1),
             "r": rnd.uniform(0.01, 0.03), "a": rnd.uniform(0, 6.28), "w": rnd.uniform(0.002, 0.006)} for i in range(1, 25)]
    script = {20: ("V07", "suspected_attack", ["position_jump", "tower_mismatch"], 0.84),
              35: ("V15", "sensor_fault", ["gps_frozen"], 0.71)}
    t = 0
    while not stop.is_set():
        t += 1
        now_ms = int(time.time() * 1000)
        for c in cars:
            c["a"] += c["w"]
            lat, lon = c["cx"] + c["r"] * math.cos(c["a"]), c["cy"] + c["r"] * math.sin(c["a"])
            hub.push_threadsafe({"type": "vehicle_state", "vehicle_id": c["vid"], "lat": lat, "lon": lon,
                                 "gps_speed_kmh": 40.0, "wheel_speed_kmh": 40.2, "cn0_dbhz": 41.5,
                                 "hdop": 0.9, "sats": 11, "road_dist_m": 4.0, "alt_dev_m": 3.0,
                                 "dr_residual_m": 6.0, "tower_dist_m": 900.0, "tower_id": "T12",
                                 "osnma": "authenticated", "trust": 0.95, "health": 0.99,
                                 "labels": [], "ts": now_ms})
        cycle = t % 80
        for start, (vid, label, reasons, conf) in script.items():
            aid = f"demo-{vid}-{t // 80}"
            if cycle == start:
                hub.push_threadsafe({"type": "alert", "alert_id": aid, "vehicle_id": vid, "label": label,
                                     "state": "active", "confidence": conf, "signals_triggered": reasons,
                                     "reason": "demo alert", "active_since": now_ms, "ts": now_ms})
            elif cycle == start + 25:
                hub.push_threadsafe({"type": "alert", "alert_id": aid, "vehicle_id": vid, "label": label,
                                     "state": "cleared", "confidence": 0.0, "signals_triggered": [],
                                     "reason": "demo cleared", "ts": now_ms})
        stop.wait(1.0)


# ---------------------------------------------------------------- attack console

VID_RE = re.compile(r"^V\d{2}$")
COMMANDS = {
    "attack": {"jump", "drift", "freeze", "clock", "stealth_drift", "stealth_lateral", "hop_reset"},
    "fault": {"gps_dropout", "frozen_gps", "tyre_leak", "fuel_leak", "wheel_sensor_dead", "odometer_stuck",
              "gyro_bias", "tyre_sensor_stuck", "fuel_sensor_stuck", "rpm_stuck"},
    "tamper": {"wheel", "odo", "rpm", "fuel", "tyres"},
    "sattack": {"wheel_frozen", "wheel_up", "wheel_down", "wheel_random", "wheel_replay", "wheel_bias",
                "odo_frozen", "odo_up", "odo_down", "odo_rollback", "odo_replay", "fuel_frozen", "fuel_up",
                "fuel_down", "fuel_replay", "fuel_slow", "tyre_frozen", "tyre_up", "tyre_down", "tyre_all_down",
                "tyre_slow", "imu_yaw_fake", "imu_frozen", "imu_replay", "imu_accel_fake", "rpm_random",
                "rpm_frozen", "rpm_zero_moving", "ignition_off", "cell_forge", "rssi_forge", "cell_replay",
                "gps_speed_fake", "gps_heading_fake", "gps_alt_fake", "gps_cn0_fake", "gps_sats_fake",
                "gps_hdop_mask", "gps_replay", "coordinated", "coordinated_full"},
    "dq": {"missing_fields", "bad_values", "bad_types", "duplicate"},
}
TRIP_KINDS = COMMANDS["attack"] | {"none"}
RATE_PER_MIN = int(os.environ.get("CONSOLE_RATE_PER_MIN", "12"))
PIN_MAX_LEN = 128
MAX_TRACKED_CLIENTS = 10_000
PIN_FAILS_MAX = 5           # per client
PIN_FAILS_GLOBAL = 30       # from everyone together: stops guessing with rotating addresses
PIN_LOCK_S = 600


def parse_command(text: str) -> Optional[str]:
    """Allow-listed console commands only; returns the normalised command or None."""
    if not isinstance(text, str) or len(text) > 60:
        return None
    parts = text.strip().split()
    if not parts:
        return None
    cmd, args = parts[0].lower(), [p.upper() if VID_RE.match(p.upper()) else p.lower() for p in parts[1:]]
    if cmd in COMMANDS and len(args) == 2 and VID_RE.match(args[0]) and args[1] in COMMANDS[cmd]:
        return f"{cmd} {args[0]} {args[1]}"
    if cmd in ("regional", "jam") and len(args) == 1 and VID_RE.match(args[0]):
        return f"{cmd} {args[0]} 2500"
    if cmd == "pair" and len(args) == 2 and all(VID_RE.match(a) for a in args) and args[0] != args[1]:
        return f"pair {args[0]} {args[1]}"
    if cmd == "clear" and len(args) == 1 and (args[0] == "all" or VID_RE.match(args[0])):
        return f"clear {args[0]}"
    if cmd == "audit" and len(args) == 1 and VID_RE.match(args[0]):
        return f"audit {args[0]}"
    if cmd == "trip" and len(args) == 5:
        route, nums, kind = parts[1].upper(), parts[2:5], parts[5].lower()
        if (re.fullmatch(r"R\d{1,2}", route) and all(re.fullmatch(r"\d{1,3}", x) and int(x) <= 100 for x in nums)
                and kind in TRIP_KINDS):
            return f"trip {route} {int(nums[0])} {int(nums[1])} {int(nums[2])} {kind}"
    return None


class Console:
    def __init__(self) -> None:
        self.producer = None
        self.lock = threading.Lock()
        self.hits: dict[str, deque] = {}
        self.fails: dict[str, deque] = {}
        self.sent = 0

    def client(self, request: Request) -> str:
        # the ingress proxy APPENDS the real client address; earlier entries are client-supplied.
        # Without a proxy (TRUST_PROXY=0) the header is ignored: a client could put anything in it.
        fwd = request.headers.get("x-forwarded-for", "") if TRUST_PROXY else ""
        ip = fwd.split(",")[-1].strip() if fwd else (request.client.host if request.client else "?")
        return ip[:64]

    def _bound(self, d: dict) -> None:
        if len(d) > MAX_TRACKED_CLIENTS:              # rotating addresses must not grow memory forever
            for key in list(d)[: len(d) - MAX_TRACKED_CLIENTS]:
                d.pop(key, None)

    def locked(self, who: str, now: float) -> bool:
        total = 0
        for key in list(self.fails):
            q = self.fails[key]
            while q and now - q[0] > PIN_LOCK_S:
                q.popleft()
            if not q:
                del self.fails[key]
            else:
                total += len(q)
        q = self.fails.get(who)
        return total >= PIN_FAILS_GLOBAL or (bool(q) and len(q) >= PIN_FAILS_MAX)

    def rate_ok(self, who: str, now: float) -> bool:
        self._bound(self.hits)
        q = self.hits.setdefault(who, deque())
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= RATE_PER_MIN:
            return False
        q.append(now)
        return True

    def publish(self, command: str) -> tuple[bool, str]:
        """-> (published, status). published is True only once the broker confirmed the command."""
        if DEMO_FEED or not KAFKA_BOOTSTRAP or not CONTROL_TOPIC:
            return False, "not sent: no Kafka / CONTROL_TOPIC configured (demo mode)"
        with self.lock:
            if self.producer is None:
                from confluent_kafka import Producer
                self.producer = Producer({**_kafka_conf(), "acks": "all", "linger.ms": 0})
            self.producer.produce(CONTROL_TOPIC, value=command.encode())
            left = self.producer.flush(5)
        if left:
            raise RuntimeError("broker did not confirm the command")
        self.sent += 1
        return True, "delivered to the simulator's control topic"


console = Console()

# ---------------------------------------------------------------- app

_stop = threading.Event()


async def _pump() -> None:
    assert hub.queue is not None
    while True:
        raw = await hub.queue.get()
        try:
            n = normalize(raw)
        except Exception:  # noqa: BLE001 - one bad message must never stop the dashboard
            n = None
        if n is None:
            hub.rejected += 1
            continue
        delta = hub.apply(n)
        if delta:
            await hub.broadcast(delta)


async def _status_loop() -> None:
    """Every 5 s tell the pages whether data is live, stale, demo or disconnected."""
    while True:
        await asyncio.sleep(5.0)
        try:
            await hub.broadcast({"type": "status", "s": hub.status()})
        except Exception:  # noqa: BLE001
            pass


@asynccontextmanager
async def lifespan(_app: FastAPI):
    hub.loop = asyncio.get_running_loop()
    hub.queue = asyncio.Queue(maxsize=10000)
    asyncio.create_task(_pump())
    asyncio.create_task(_status_loop())
    if DEMO_FEED:
        threading.Thread(target=demo_thread, args=(_stop,), daemon=True).start()
    elif KAFKA_BOOTSTRAP:
        threading.Thread(target=kafka_thread, args=(_stop,), daemon=True).start()
    else:
        hub.kafka_status = "KAFKA_BOOTSTRAP not set"
        log.warning(hub.kafka_status)
    if CONSOLE_PIN and len(CONSOLE_PIN) < 6:
        log.warning("CONSOLE_PIN is shorter than 6 characters: use a longer one")
    yield
    _stop.set()


api = FastAPI(title="ShadowCheck dashboard", lifespan=lifespan)


def _token_ok(token: Optional[str]) -> bool:
    if not VIEW_TOKEN:
        return True
    return isinstance(token, str) and hmac.compare_digest(
        hashlib.sha256(token.encode("utf-8", "replace")).digest(), hashlib.sha256(VIEW_TOKEN.encode()).digest())


SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    # map tiles come from CARTO / OSM; everything else is served from here
    "Content-Security-Policy": ("default-src 'self'; img-src 'self' data: https://*.basemap.cartocdn.com "
                                "https://tile.openstreetmap.org; style-src 'self' 'unsafe-inline'; "
                                "script-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; "
                                "frame-ancestors 'none'"),
}


@api.get("/")
async def index(request: Request):
    if not _token_ok(request.query_params.get("token")):
        return JSONResponse({"error": "this dashboard needs ?token=..."}, status_code=401)
    return FileResponse(STATIC_DIR / "index.html", headers=SECURITY_HEADERS)


@api.get("/api/routes")
async def routes() -> JSONResponse:
    """Route names and simplified shapes for the console's trip planner (public map data only)."""
    try:
        with open(WORLD_DIR / "routes.json") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return JSONResponse({"routes": []})
    out = []
    for rid, r in list(data.items())[:20] if isinstance(data, dict) else []:
        pts = r.get("points") if isinstance(r, dict) else None
        if not isinstance(pts, list) or len(pts) < 2:
            continue
        step = max(1, len(pts) // 120)
        out.append({"id": str(rid)[:8], "name": str(r.get("name", rid))[:60],
                    "points": [[round(p[0], 5), round(p[1], 5)] for p in pts[::step] + [pts[-1]]]})
    return JSONResponse({"routes": out})


@api.get("/console")
async def console_page() -> FileResponse:
    return FileResponse(STATIC_DIR / "console.html", headers=SECURITY_HEADERS)


@api.post("/api/command")
async def command(request: Request) -> JSONResponse:
    now = time.time()
    who = console.client(request)
    if not CONSOLE_PIN:
        return JSONResponse({"ok": False, "error": "console disabled (no CONSOLE_PIN set)"}, status_code=403)
    if console.locked(who, now):
        return JSONResponse({"ok": False, "error": "too many wrong PINs - try again later"}, status_code=429)
    if not console.rate_ok(who, now):
        return JSONResponse({"ok": False, "error": "slow down - too many commands"}, status_code=429)
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"ok": False, "error": "bad request"}, status_code=400)
    if not isinstance(body, dict):
        return JSONResponse({"ok": False, "error": "bad request"}, status_code=400)
    pin = body.get("pin") if isinstance(body.get("pin"), str) else ""
    # full-length, constant-time comparison of digests (the old code compared only the first 64 bytes,
    # so for a PIN longer than 64 characters the rest was never checked)
    ok_pin = len(pin) <= PIN_MAX_LEN and hmac.compare_digest(
        hashlib.sha256(pin.encode("utf-8", "replace")).digest(),
        hashlib.sha256(CONSOLE_PIN.encode("utf-8", "replace")).digest())
    if not ok_pin:
        console._bound(console.fails)
        console.fails.setdefault(who, deque()).append(now)
        return JSONResponse({"ok": False, "error": "wrong PIN"}, status_code=401)
    cmd = parse_command(body.get("command"))
    if cmd is None:
        return JSONResponse({"ok": False, "error": "command not allowed"}, status_code=400)
    try:
        published, status = await asyncio.get_running_loop().run_in_executor(None, console.publish, cmd)
    except Exception as exc:  # noqa: BLE001
        log.warning("console publish failed: %s", exc)
        return JSONResponse({"ok": False, "accepted": True, "published": False, "command": cmd,
                             "error": "command accepted but NOT delivered: the broker did not confirm it"},
                            status_code=502)
    parts = cmd.split()
    targets = [p for p in parts[1:] if VID_RE.match(p)]
    if published and parts[0] in ("attack", "fault", "regional", "jam", "pair", "dq", "tamper", "sattack"):
        for v in targets:
            hub.launched[v] = (now, cmd)               # "caught in N s" only counts commands really sent
    if published and parts[0] == "trip":
        hub.launched["V25"] = (now, cmd)
    log.info("console: %s -> %s", cmd, status)
    return JSONResponse({"ok": published, "accepted": True, "published": published, "command": cmd,
                         "status": status}, status_code=200 if published else 503)


@api.get("/health")
async def health() -> JSONResponse:
    age = time.time() - hub.last_msg if hub.last_msg else None
    return JSONResponse({"status": hub.status()["state"], "source": hub.kafka_status, "demo": DEMO_FEED,
                         "lastMessageAgeS": age,
                         "received": hub.received, "rejected": hub.rejected, "ignored": hub.ignored,
                         "vehicles": len(hub.vehicles), "activeAlerts": len(hub.active),
                         "incidents": len(hub.incidents), "viewers": len(hub.clients),
                         "console": bool(CONSOLE_PIN), "commandsSent": console.sent})


def _origin_ok(ws: WebSocket) -> bool:
    """Only pages served by this bridge (same host) or listed ALLOWED_ORIGINS may open the socket:
    stops another website from reading the fleet through a visitor's browser."""
    origin = (ws.headers.get("origin") or "").rstrip("/")
    if not origin:
        return True                                  # non-browser clients send no Origin
    if origin in ALLOWED_ORIGINS:
        return True
    host = ws.headers.get("x-forwarded-host") if TRUST_PROXY else None
    host = (host or ws.headers.get("host") or "").split(",")[0].strip()
    return origin.split("://", 1)[-1] == host


@api.websocket("/ws")
async def ws(ws: WebSocket) -> None:
    if not _origin_ok(ws) or not _token_ok(ws.query_params.get("token")):
        await ws.close(code=1008)                    # policy violation
        return
    if len(hub.clients) >= MAX_WS_CLIENTS:
        await ws.close(code=1013)                    # try again later
        return
    await ws.accept()
    hub.clients.add(ws)
    try:
        await ws.send_text(json.dumps(hub.snapshot(), separators=(",", ":")))
        while True:
            await ws.receive_text()  # read-only: ignore anything the browser sends
    except WebSocketDisconnect:
        pass
    finally:
        hub.clients.discard(ws)


api.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


# ---------------------------------------------------------------- ingress path handling
# Condense's Expose HTTP(s) serves the app under an ingress path such as /<something>/. Whether that
# prefix is stripped before the request reaches us is not documented, so map every request onto our
# routes by its ending. Works at the root, under a stripped prefix, or under an unstripped one.


def route_for(path: str) -> str:
    for end in ("/ws", "/health", "/console", "/api/command", "/api/routes"):
        if path.endswith(end):
            return end
    i = path.find("/static/")
    if i != -1:
        return path[i:]
    return "/"


class IngressPaths:
    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            path = route_for(scope.get("path", "/"))
            scope = {**scope, "path": path, "raw_path": path.encode(), "root_path": ""}
        await self.inner(scope, receive, send)


app = IngressPaths(api)
