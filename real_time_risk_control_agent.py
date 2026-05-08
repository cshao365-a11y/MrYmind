"""Real-time data collection and risk-control agent.

A complete, runnable reference implementation in Python.

Features
- Collects real-time events from:
  1) a webhook endpoint
  2) a polling task that can read from an HTTP JSON source
- Performs rule-based risk control:
  - required-field validation
  - blacklist checks
  - per-entity velocity limits
  - amount thresholds
  - simple anomaly scoring
- Persists events and decisions to SQLite
- Exposes APIs for health, ingest, and querying recent decisions

Run
    pip install fastapi uvicorn aiohttp pydantic
    uvicorn real_time_risk_control_agent:app --reload --host 0.0.0.0 --port 8000

Example ingest
    curl -X POST http://127.0.0.1:8000/ingest \
      -H 'Content-Type: application/json' \
      -d '{"event_id":"e1","user_id":"u1","amount":1200,"currency":"CNY","ip":"1.2.3.4","source":"web"}'

Notes
- This is a production-style starter, not a full compliance system.
- For production, add authentication, observability, distributed storage, message queues, and more robust model-based scoring.
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import os
import sqlite3
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Literal, Optional, Tuple

import aiohttp
from fastapi import BackgroundTasks, FastAPI, HTTPException
from pydantic import BaseModel, Field


# -----------------------------
# Configuration
# -----------------------------

DB_PATH = os.getenv("RISK_AGENT_DB", "risk_agent.db")
POLL_INTERVAL_SECONDS = float(os.getenv("POLL_INTERVAL_SECONDS", "5"))
POLL_SOURCE_URL = os.getenv("POLL_SOURCE_URL", "")  # optional HTTP JSON source
MAX_RECENT_EVENTS_PER_USER = int(os.getenv("MAX_RECENT_EVENTS_PER_USER", "20"))
MAX_AMOUNT = float(os.getenv("MAX_AMOUNT", "10000"))
REVIEW_THRESHOLD = float(os.getenv("REVIEW_THRESHOLD", "0.45"))
BLOCK_THRESHOLD = float(os.getenv("BLOCK_THRESHOLD", "0.75"))

BLACKLISTED_USERS = set(filter(None, os.getenv("BLACKLISTED_USERS", "bad_user_1,bad_user_2").split(",")))
BLACKLISTED_IPS = set(filter(None, os.getenv("BLACKLISTED_IPS", "10.0.0.66,192.168.1.13").split(",")))
BLACKLISTED_CARDS = set(filter(None, os.getenv("BLACKLISTED_CARDS", "4111111111111111").split(",")))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s - %(message)s",
)
logger = logging.getLogger("risk-agent")


# -----------------------------
# Data models
# -----------------------------

class IncomingEvent(BaseModel):
    event_id: str = Field(..., description="Unique event identifier")
    user_id: str = Field(..., description="Customer/user identifier")
    amount: float = Field(..., ge=0)
    currency: str = Field(default="CNY")
    ip: str = Field(...)
    source: str = Field(default="web")
    card_no: Optional[str] = None
    merchant_id: Optional[str] = None
    timestamp_ms: Optional[int] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


DecisionStatus = Literal["ALLOW", "REVIEW", "BLOCK"]


class RiskDecision(BaseModel):
    event_id: str
    user_id: str
    score: float
    status: DecisionStatus
    reasons: List[str]
    created_at: str


@dataclass
class RiskFeatures:
    velocity_1m: int = 0
    velocity_10m: int = 0
    velocity_1h: int = 0
    user_recent_amount_avg: float = 0.0
    amount_ratio_to_avg: float = 1.0
    hour_of_day: int = 0
    is_blacklisted: bool = False
    missing_fields_penalty: float = 0.0


# -----------------------------
# Storage layer
# -----------------------------

class SQLiteStore:
    def __init__(self, path: str):
        self.path = path
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    amount REAL NOT NULL,
                    currency TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    source TEXT NOT NULL,
                    card_no TEXT,
                    merchant_id TEXT,
                    timestamp_ms INTEGER NOT NULL,
                    raw_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS decisions (
                    event_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    score REAL NOT NULL,
                    status TEXT NOT NULL,
                    reasons TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.commit()
        finally:
            conn.close()

    def save_event(self, ev: IncomingEvent) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT OR REPLACE INTO events
                (event_id, user_id, amount, currency, ip, source, card_no, merchant_id, timestamp_ms, raw_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev.event_id,
                    ev.user_id,
                    ev.amount,
                    ev.currency,
                    ev.ip,
                    ev.source,
                    ev.card_no,
                    ev.merchant_id,
                    ev.timestamp_ms or int(time.time() * 1000),
                    ev.model_dump_json(),
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def save_decision(self, decision: RiskDecision) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT OR REPLACE INTO decisions
                (event_id, user_id, score, status, reasons, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    decision.event_id,
                    decision.user_id,
                    decision.score,
                    decision.status,
                    json.dumps(decision.reasons, ensure_ascii=False),
                    decision.created_at,
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def fetch_recent_decisions(self, limit: int = 50) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM decisions ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def fetch_user_history(self, user_id: str, since_ms: int) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT amount, timestamp_ms
                FROM events
                WHERE user_id = ? AND timestamp_ms >= ?
                ORDER BY timestamp_ms DESC
                LIMIT ?
                """,
                (user_id, since_ms, MAX_RECENT_EVENTS_PER_USER),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()


store = SQLiteStore(DB_PATH)


# -----------------------------
# Risk engine
# -----------------------------

class RiskEngine:
    def __init__(self, store: SQLiteStore):
        self.store = store
        self.user_event_times: Dict[str, Deque[int]] = defaultdict(deque)
        self.user_amounts: Dict[str, Deque[float]] = defaultdict(deque)

    def _required_field_penalty(self, ev: IncomingEvent) -> Tuple[float, List[str]]:
        reasons = []
        penalty = 0.0
        if not ev.event_id:
            penalty += 0.4
            reasons.append("missing_event_id")
        if not ev.user_id:
            penalty += 0.5
            reasons.append("missing_user_id")
        if ev.amount is None:
            penalty += 0.5
            reasons.append("missing_amount")
        if not ev.ip:
            penalty += 0.3
            reasons.append("missing_ip")
        return penalty, reasons

    def _build_features(self, ev: IncomingEvent) -> RiskFeatures:
        now_ms = ev.timestamp_ms or int(time.time() * 1000)
        history = self.store.fetch_user_history(ev.user_id, since_ms=now_ms - 3600 * 1000)
        amounts = [float(x["amount"]) for x in history if x.get("amount") is not None]
        avg_amount = sum(amounts) / len(amounts) if amounts else 0.0
        amount_ratio = (ev.amount / avg_amount) if avg_amount > 0 else 1.0

        # rolling in-memory velocity counters
        q = self.user_event_times[ev.user_id]
        while q and q[0] < now_ms - 3600 * 1000:
            q.popleft()
        v1h = len(q)
        v10m = sum(1 for t in q if t >= now_ms - 10 * 60 * 1000)
        v1m = sum(1 for t in q if t >= now_ms - 60 * 1000)

        return RiskFeatures(
            velocity_1m=v1m,
            velocity_10m=v10m,
            velocity_1h=v1h,
            user_recent_amount_avg=avg_amount,
            amount_ratio_to_avg=amount_ratio,
            hour_of_day=datetime.fromtimestamp(now_ms / 1000, tz=timezone.utc).hour,
            is_blacklisted=(ev.user_id in BLACKLISTED_USERS or ev.ip in BLACKLISTED_IPS or (ev.card_no or "") in BLACKLISTED_CARDS),
        )

    def _score(self, ev: IncomingEvent, f: RiskFeatures) -> Tuple[float, List[str]]:
        reasons: List[str] = []
        score = 0.0

        # Blacklist = near-automatic high risk
        if f.is_blacklisted:
            score += 0.9
            reasons.append("blacklisted_entity")

        # Velocity risk
        if f.velocity_1m >= 5:
            score += 0.35
            reasons.append("high_velocity_1m")
        if f.velocity_10m >= 20:
            score += 0.25
            reasons.append("high_velocity_10m")
        if f.velocity_1h >= 50:
            score += 0.2
            reasons.append("high_velocity_1h")

        # Amount risk
        if ev.amount >= MAX_AMOUNT:
            score += 0.35
            reasons.append("amount_exceeds_limit")
        elif ev.amount >= MAX_AMOUNT * 0.7:
            score += 0.2
            reasons.append("amount_near_limit")

        if f.user_recent_amount_avg > 0 and f.amount_ratio_to_avg >= 8:
            score += 0.3
            reasons.append("amount_anomaly_vs_history")
        elif f.user_recent_amount_avg > 0 and f.amount_ratio_to_avg >= 4:
            score += 0.15
            reasons.append("amount_unusual_vs_history")

        # Time-of-day heuristics, example only
        if 0 <= f.hour_of_day <= 5:
            score += 0.08
            reasons.append("late_night_activity")

        # Missing/weak metadata
        penalty, missing_reasons = self._required_field_penalty(ev)
        score += penalty
        reasons.extend(missing_reasons)

        # Simple normalization
        score = min(1.0, max(0.0, score))
        return score, reasons

    def evaluate(self, ev: IncomingEvent) -> RiskDecision:
        # Update rolling counters before scoring for real-time velocity
        now_ms = ev.timestamp_ms or int(time.time() * 1000)
        q = self.user_event_times[ev.user_id]
        q.append(now_ms)

        amounts = self.user_amounts[ev.user_id]
        amounts.append(ev.amount)
        while len(amounts) > MAX_RECENT_EVENTS_PER_USER:
            amounts.popleft()

        features = self._build_features(ev)
        score, reasons = self._score(ev, features)

        if score >= BLOCK_THRESHOLD:
            status: DecisionStatus = "BLOCK"
        elif score >= REVIEW_THRESHOLD:
            status = "REVIEW"
        else:
            status = "ALLOW"

        decision = RiskDecision(
            event_id=ev.event_id,
            user_id=ev.user_id,
            score=round(score, 4),
            status=status,
            reasons=reasons,
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        return decision


engine = RiskEngine(store)


# -----------------------------
# Poller
# -----------------------------

class Poller:
    def __init__(self, source_url: str, interval_seconds: float):
        self.source_url = source_url
        self.interval_seconds = interval_seconds
        self.running = False
        self._task: Optional[asyncio.Task] = None

    async def start(self) -> None:
        if not self.source_url:
            logger.info("Polling disabled because POLL_SOURCE_URL is empty")
            return
        if self.running:
            return
        self.running = True
        self._task = asyncio.create_task(self._run())
        logger.info("Polling started: %s", self.source_url)

    async def stop(self) -> None:
        self.running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    async def _run(self) -> None:
        async with aiohttp.ClientSession() as session:
            while self.running:
                try:
                    async with session.get(self.source_url, timeout=10) as resp:
                        resp.raise_for_status()
                        payload = await resp.json()
                        events = payload if isinstance(payload, list) else payload.get("events", [])
                        for item in events:
                            try:
                                ev = IncomingEvent.model_validate(item)
                                process_event(ev)
                            except Exception as exc:
                                logger.exception("Failed to process polled event: %s", exc)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.exception("Polling error: %s", exc)
                await asyncio.sleep(self.interval_seconds)


poller = Poller(POLL_SOURCE_URL, POLL_INTERVAL_SECONDS)


# -----------------------------
# Processing pipeline
# -----------------------------

def process_event(ev: IncomingEvent) -> RiskDecision:
    store.save_event(ev)
    decision = engine.evaluate(ev)
    store.save_decision(decision)
    logger.info(
        "processed event_id=%s user_id=%s score=%.2f status=%s reasons=%s",
        ev.event_id,
        ev.user_id,
        decision.score,
        decision.status,
        ",".join(decision.reasons),
    )
    return decision


# -----------------------------
# FastAPI app
# -----------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    await poller.start()
    yield
    await poller.stop()


app = FastAPI(title="Real-time Risk Control Agent", version="1.0.0", lifespan=lifespan)


@app.get("/health")
def health() -> Dict[str, Any]:
    return {
        "status": "ok",
        "db": DB_PATH,
        "polling_enabled": bool(POLL_SOURCE_URL),
        "thresholds": {
            "review": REVIEW_THRESHOLD,
            "block": BLOCK_THRESHOLD,
        },
        "time_utc": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/ingest", response_model=RiskDecision)
def ingest(event: IncomingEvent, background_tasks: BackgroundTasks) -> RiskDecision:
    try:
        decision = process_event(event)
        return decision
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"ingest failed: {exc}") from exc


@app.post("/ingest/batch", response_model=List[RiskDecision])
def ingest_batch(events: List[IncomingEvent]) -> List[RiskDecision]:
    decisions: List[RiskDecision] = []
    for ev in events:
        try:
            decisions.append(process_event(ev))
        except Exception as exc:
            logger.exception("Batch ingest failed for event %s: %s", ev.event_id, exc)
    return decisions


@app.get("/decisions/recent")
def recent_decisions(limit: int = 20) -> Dict[str, Any]:
    limit = max(1, min(limit, 200))
    return {"items": store.fetch_recent_decisions(limit=limit)}


@app.get("/decision/{event_id}")
def get_decision(event_id: str) -> Dict[str, Any]:
    conn = store._connect()
    try:
        row = conn.execute("SELECT * FROM decisions WHERE event_id = ?", (event_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="decision not found")
        item = dict(row)
        item["reasons"] = json.loads(item["reasons"])
        return item
    finally:
        conn.close()


@app.get("/sample/events")
def sample_events() -> Dict[str, Any]:
    now_ms = int(time.time() * 1000)
    demo = [
        {
            "event_id": f"demo_{now_ms}_1",
            "user_id": "u_1001",
            "amount": 120.0,
            "currency": "CNY",
            "ip": "1.1.1.1",
            "source": "api",
            "timestamp_ms": now_ms,
        },
        {
            "event_id": f"demo_{now_ms}_2",
            "user_id": "u_1001",
            "amount": 9200.0,
            "currency": "CNY",
            "ip": "1.1.1.1",
            "source": "api",
            "timestamp_ms": now_ms,
        },
        {
            "event_id": f"demo_{now_ms}_3",
            "user_id": "bad_user_1",
            "amount": 50.0,
            "currency": "CNY",
            "ip": "8.8.8.8",
            "source": "api",
            "timestamp_ms": now_ms,
        },
    ]
    return {"events": demo}


@app.post("/reset-demo-db")
def reset_demo_db() -> Dict[str, str]:
    """Dangerous helper for local testing only."""
    path = Path(DB_PATH)
    if path.exists():
        path.unlink()
    global store, engine
    store = SQLiteStore(DB_PATH)
    engine = RiskEngine(store)
    return {"status": "reset"}


# -----------------------------
# Local demo runner
# -----------------------------

async def _demo() -> None:
    """Run a quick local demonstration without HTTP calls."""
    events = [
        IncomingEvent(event_id="e-1", user_id="alice", amount=120, ip="9.9.9.9", source="demo"),
        IncomingEvent(event_id="e-2", user_id="alice", amount=180, ip="9.9.9.9", source="demo"),
        IncomingEvent(event_id="e-3", user_id="alice", amount=250, ip="9.9.9.9", source="demo"),
        IncomingEvent(event_id="e-4", user_id="alice", amount=9000, ip="9.9.9.9", source="demo"),
        IncomingEvent(event_id="e-5", user_id="bad_user_1", amount=10, ip="9.9.9.9", source="demo"),
    ]
    for ev in events:
        d = process_event(ev)
        print(d.model_dump_json(indent=2, ensure_ascii=False))


if __name__ == "__main__":
    asyncio.run(_demo())
