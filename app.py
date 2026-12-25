import asyncio
import hmac
import json
import logging
import os
from collections import defaultdict
from contextlib import asynccontextmanager, suppress

import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Gauge, generate_latest

import ensemble_ai.crypto as crypto
import ensemble_ai.db as db
from ensemble_ai import workflow

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)

_WS_SUBPROTOCOL = "ensemble-v1"
_WS_MAX_PER_IP = 5
_ws_connections_per_ip: defaultdict[str, int] = defaultdict(int)


class ConnectionManager:
    """Single-poller fan-out broadcaster with bounded per-client queues."""

    def __init__(self) -> None:
        self._clients: set[asyncio.Queue[str]] = set()
        self._last_payload: str | None = None
        self._event: asyncio.Event | None = None

    def reset_for_loop(self) -> None:
        self._event = asyncio.Event()
        self._last_payload = None

    def notify(self) -> None:
        if self._event is not None:
            self._event.set()

    def register(self) -> asyncio.Queue[str]:
        q: asyncio.Queue[str] = asyncio.Queue(maxsize=16)
        self._clients.add(q)
        return q

    def unregister(self, q: asyncio.Queue[str]) -> None:
        self._clients.discard(q)

    def broadcast(self, payload: str) -> None:
        if payload == self._last_payload:
            return
        self._last_payload = payload
        for q in list(self._clients):
            if q.full():
                with suppress(asyncio.QueueEmpty):
                    q.get_nowait()
            with suppress(asyncio.QueueFull):
                q.put_nowait(payload)

    async def poll_loop(self) -> None:
        while True:
            event = self._event
            try:
                if event is not None:
                    await asyncio.wait_for(event.wait(), timeout=0.5)
                    event.clear()
                else:
                    await asyncio.sleep(0.5)
            except TimeoutError:
                pass
            if not self._clients:
                continue
            state = await asyncio.to_thread(db.get_full_state)
            if state:
                self.broadcast(json.dumps(state, sort_keys=True, default=str))


manager = ConnectionManager()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    manager.reset_for_loop()
    poller = asyncio.create_task(manager.poll_loop())
    try:
        yield
    finally:
        poller.cancel()
        with suppress(asyncio.CancelledError):
            await poller


app = FastAPI(lifespan=lifespan)

logger.info("Initializing Ensemble C2 server...")
crypto.init_key()
db.init_db()
logger.info("SQLite DB initialized")

frontend_dist = os.path.join(os.path.dirname(__file__), "frontend", "dist")
if os.path.exists(frontend_dist):
    app.mount("/assets", StaticFiles(directory=os.path.join(frontend_dist, "assets")), name="assets")
    logger.info(f"Serving frontend from {frontend_dist}")


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "connect-src 'self' ws: wss:; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "base-uri 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


@app.get("/health")
async def health():
    state = await asyncio.to_thread(db.get_full_state)
    return {"status": "ok", "active_agent": state.get("active_agent", "IDLE")}


@app.get("/metrics")
async def metrics():
    state = await asyncio.to_thread(db.get_full_state)
    registry = CollectorRegistry()
    Gauge("ensemble_swarm_critical_total", "Total critical vulnerabilities detected", registry=registry).set(
        state.get("metrics", {}).get("critical", 0)
    )
    Gauge("ensemble_swarm_confidence", "Current confidence score (0-99)", registry=registry).set(
        state.get("confidence", 0)
    )
    Gauge("ensemble_swarm_mttr_seconds", "Mean time to recovery in seconds", registry=registry).set(
        state.get("metrics", {}).get("mttr_seconds", 0)
    )
    Gauge("ensemble_swarm_awaiting_approval", "1 if workflow is paused for human approval", registry=registry).set(
        state.get("awaiting_approval", 0)
    )
    return Response(content=generate_latest(registry), media_type=CONTENT_TYPE_LATEST)


@app.get("/")
async def get_dashboard():
    index_path = os.path.join(frontend_dist, "index.html")
    if await asyncio.to_thread(os.path.exists, index_path):
        return FileResponse(index_path)
    return HTMLResponse("<h1>Ensemble AI — Frontend not built. Run ./start.sh first.</h1>", status_code=503)


def _check_admin_auth(x_api_key: str = Header(default="", alias="X-API-Key")):
    """Fail-closed admin auth. Requires ENSEMBLE_ADMIN_API_KEY unless ENSEMBLE_ALLOW_UNAUTH_LOCAL=1."""
    expected = os.environ.get("ENSEMBLE_ADMIN_API_KEY")
    if expected:
        if not hmac.compare_digest(x_api_key, expected):
            raise HTTPException(status_code=401, detail="unauthorized")
        return
    if os.environ.get("ENSEMBLE_ALLOW_UNAUTH_LOCAL") == "1":
        return
    raise HTTPException(status_code=401, detail="admin API key not configured")


@app.get("/api/vulns")
async def list_vulns(auth=Depends(_check_admin_auth)):
    return JSONResponse(await asyncio.to_thread(db.list_vulnerabilities))


@app.get("/api/audit_log")
async def audit_log(limit: int = Query(default=50, ge=1, le=500), auth=Depends(_check_admin_auth)):
    return JSONResponse(await asyncio.to_thread(db.get_audit_log, limit))


@app.post("/approve")
async def approve(auth=Depends(_check_admin_auth)):
    await asyncio.to_thread(workflow.approve_deployment, details="WAF deployment approved via dashboard")
    manager.notify()
    return {"status": "approved"}


@app.post("/reject")
async def reject(auth=Depends(_check_admin_auth)):
    await asyncio.to_thread(workflow.reject_deployment, details="WAF deployment rejected via dashboard")
    manager.notify()
    return {"status": "rejected"}


@app.post("/api/trigger")
async def trigger_sast(request: Request, auth=Depends(_check_admin_auth)):
    try:
        payload = await request.json()
        sast_report = payload.get("sast_report", {})
        vulnerabilities_created = await asyncio.to_thread(workflow.ingest_sast_report, sast_report)
        manager.notify()
        return {"status": "triggered", "vulnerabilities_created": vulnerabilities_created}
    except Exception:
        logger.exception("Failed to process trigger")
        return JSONResponse({"error": "Invalid SAST trigger payload"}, status_code=400)


def _extract_ws_client_ip(websocket: WebSocket) -> str:
    if os.environ.get("ENSEMBLE_TRUST_PROXY") == "1":
        xff = websocket.headers.get("x-forwarded-for", "")
        if xff:
            return xff.split(",")[-1].strip()
    return websocket.client.host if websocket.client else "unknown"


def _extract_ws_subprotocol_token(websocket: WebSocket) -> tuple[str | None, str]:
    raw = websocket.headers.get("sec-websocket-protocol", "")
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    accepted = _WS_SUBPROTOCOL if _WS_SUBPROTOCOL in parts else None
    token = ""
    if accepted:
        idx = parts.index(_WS_SUBPROTOCOL)
        if idx + 1 < len(parts):
            token = parts[idx + 1]
    return accepted, token


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    admin_key = os.environ.get("ENSEMBLE_ADMIN_API_KEY")
    allow_unauth = os.environ.get("ENSEMBLE_ALLOW_UNAUTH_LOCAL") == "1"
    accepted_subprotocol, provided_token = _extract_ws_subprotocol_token(websocket)

    if admin_key:
        if not hmac.compare_digest(provided_token, admin_key):
            await websocket.close(code=4401)
            return
    elif not allow_unauth:
        await websocket.close(code=4401)
        return

    client_ip = _extract_ws_client_ip(websocket)
    if _ws_connections_per_ip[client_ip] >= _WS_MAX_PER_IP:
        logger.warning(f"[WS] Rate limit hit for {client_ip} ({_ws_connections_per_ip[client_ip]} connections)")
        await websocket.close(code=1013)
        return

    await websocket.accept(subprotocol=accepted_subprotocol)
    _ws_connections_per_ip[client_ip] += 1
    queue = manager.register()
    logger.info(f"[WS] C2 client connected ({client_ip}, total: {_ws_connections_per_ip[client_ip]})")

    try:
        state = await asyncio.to_thread(db.get_full_state)
        if state:
            await websocket.send_text(json.dumps(state, sort_keys=True, default=str))

        while True:
            payload = await queue.get()
            await websocket.send_text(payload)
    except WebSocketDisconnect:
        logger.info(f"[WS] C2 client disconnected ({client_ip})")
    finally:
        manager.unregister(queue)
        _ws_connections_per_ip[client_ip] -= 1
        if _ws_connections_per_ip[client_ip] <= 0:
            del _ws_connections_per_ip[client_ip]


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8501"))
    logger.info(f"ENSEMBLE C2 WebSocket Server starting on port {port}...")
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="info")
