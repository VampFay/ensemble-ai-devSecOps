import logging
import os
import sqlite3
import time
from contextlib import contextmanager

from ensemble_ai import crypto

logger = logging.getLogger(__name__)
DB_PATH = "scratch/state.db"

_state_cache = None
_state_cache_time = 0.0


def _encrypt(plaintext: str) -> str:
    return crypto.encrypt(plaintext)


def _decrypt(ciphertext: str) -> str:
    return crypto.decrypt(ciphertext)


def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


@contextmanager
def db_conn(row_factory=None):
    conn = get_db_connection()
    if row_factory is not None:
        conn.row_factory = row_factory
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    with db_conn() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS system_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                active_agent TEXT DEFAULT 'IDLE',
                timeline_step INTEGER DEFAULT 0,
                target_file TEXT DEFAULT '',
                code_before TEXT DEFAULT '// Awaiting target assignment from Triage...',
                code_after TEXT DEFAULT '// Awaiting patch from Developer agent...',
                exploit_status TEXT DEFAULT 'PENDING',
                patch_status TEXT DEFAULT 'PENDING',
                confidence INTEGER DEFAULT 0,
                signature_type TEXT DEFAULT 'UNKNOWN',
                root_cause TEXT DEFAULT '',
                fix_applied TEXT DEFAULT '',
                security_impact TEXT DEFAULT '',
                waf_rule_file TEXT DEFAULT '',
                deploy_status TEXT DEFAULT 'PENDING',
                metric_critical INTEGER DEFAULT 0,
                metric_active_agents TEXT DEFAULT '5/5',
                metric_mttr_seconds REAL DEFAULT 0.0,
                run_start_time REAL DEFAULT 0.0,
                current_vuln_id INTEGER DEFAULT NULL,
                tenant_id TEXT DEFAULT 'default',
                awaiting_approval INTEGER DEFAULT 0,
                approved INTEGER DEFAULT 0
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT DEFAULT 'default',
                target_file TEXT,
                vuln_class TEXT,
                cwe_id TEXT,
                cvss REAL DEFAULT 0.0,
                status TEXT DEFAULT 'open',
                created_at REAL,
                resolved_at REAL,
                confidence INTEGER DEFAULT 0
            )
        """)
        cursor.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_vuln_dedupe
            ON vulnerabilities(target_file, cwe_id)
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS telemetry_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                agent TEXT,
                msg TEXT,
                status TEXT
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS cycle_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                started_at REAL,
                completed_at REAL,
                status TEXT,
                vuln_class TEXT
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                actor TEXT,
                action TEXT,
                vuln_id INTEGER,
                details TEXT
            )
        """)
        cursor.execute("INSERT OR IGNORE INTO system_state (id) VALUES (1)")


def log_audit(actor: str, action: str, vuln_id: int | None = None, details: str = ""):
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    with db_conn() as conn:
        conn.execute(
            "INSERT INTO audit_log (timestamp, actor, action, vuln_id, details) VALUES (?, ?, ?, ?, ?)",
            (ts, actor, action, vuln_id, details),
        )


def create_vulnerability_with_status(
    target_file: str, vuln_class: str, cwe_id: str = "", cvss: float = 0.0
) -> tuple[int | None, bool]:
    """Register a vulnerability with race-free dedupe. Returns (vuln_id, created)."""
    with db_conn() as conn:
        cursor = conn.execute(
            "INSERT OR IGNORE INTO vulnerabilities (target_file, vuln_class, cwe_id, cvss, status, created_at) "
            "VALUES (?, ?, ?, ?, 'open', ?)",
            (target_file, vuln_class, cwe_id, cvss, time.time()),
        )
        created = cursor.rowcount > 0
        if created:
            vuln_id = cursor.lastrowid
        else:
            row = conn.execute(
                "SELECT id FROM vulnerabilities WHERE target_file = ? AND cwe_id = ?",
                (target_file, cwe_id),
            ).fetchone()
            vuln_id = row[0] if row else None
        if vuln_id:
            conn.execute("UPDATE system_state SET current_vuln_id = ? WHERE id = 1", (vuln_id,))
    invalidate_state_cache()
    return vuln_id, created


def create_vulnerability(target_file: str, vuln_class: str, cwe_id: str = "", cvss: float = 0.0) -> int | None:
    vuln_id, _ = create_vulnerability_with_status(target_file, vuln_class, cwe_id, cvss)
    return vuln_id


def list_vulnerabilities(tenant_id: str = "default"):
    with db_conn(row_factory=sqlite3.Row) as conn:
        rows = conn.execute(
            "SELECT id, target_file, vuln_class, cwe_id, cvss, status, created_at, resolved_at, confidence "
            "FROM vulnerabilities WHERE tenant_id = ? ORDER BY id DESC",
            (tenant_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_audit_log(limit: int = 50):
    with db_conn(row_factory=sqlite3.Row) as conn:
        rows = conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def record_cycle_start(vuln_class: str = "Unknown"):
    with db_conn() as conn:
        conn.execute(
            "INSERT INTO cycle_history (started_at, status, vuln_class) VALUES (?, ?, ?)",
            (time.time(), "in_progress", vuln_class),
        )
    invalidate_state_cache()


def record_cycle_completion(status: str):
    with db_conn() as conn:
        conn.execute(
            "UPDATE cycle_history SET completed_at = ?, status = ? WHERE id = (SELECT MAX(id) FROM cycle_history)",
            (time.time(), status),
        )
    invalidate_state_cache()


def _compute_success_rate(conn: sqlite3.Connection) -> str:
    rows = conn.execute(
        "SELECT status FROM cycle_history WHERE status != 'in_progress' ORDER BY id DESC LIMIT 10"
    ).fetchall()
    if not rows:
        return "N/A"
    successes = sum(1 for r in rows if r[0] == "success")
    total = len(rows)
    pct = round((successes / total) * 100)
    return f"{successes}/{total} ({pct}%)"


def get_success_rate() -> str:
    with db_conn() as conn:
        return _compute_success_rate(conn)


def update_system_state(
    agent=None, step=None, code_before=None, code_after=None, target_file=None,
    exploit_status=None, patch_status=None, confidence=None, signature_type=None,
    root_cause=None, fix_applied=None, security_impact=None,
    waf_rule_file=None, deploy_status=None, run_start_time=None,
):
    with db_conn() as conn:
        cursor = conn.cursor()
        fields = []
        params = []

        if agent is not None:
            fields.append("active_agent = ?")
            params.append(agent)
        if step is not None:
            fields.append("timeline_step = ?")
            params.append(step)
            if step == 1:
                fields.append("metric_critical = metric_critical + 1")
                fields.append("run_start_time = ?")
                params.append(time.time())
        if target_file is not None:
            fields.append("target_file = ?")
            params.append(target_file)
        if code_before is not None:
            fields.append("code_before = ?")
            params.append(_encrypt(code_before))
        if code_after is not None:
            fields.append("code_after = ?")
            params.append(_encrypt(code_after))
            row = cursor.execute("SELECT run_start_time FROM system_state WHERE id = 1").fetchone()
            if row and row[0] and row[0] > 0:
                fields.append("metric_mttr_seconds = ?")
                params.append(round(time.time() - row[0], 1))
        if exploit_status is not None:
            fields.append("exploit_status = ?")
            params.append(exploit_status)
        if patch_status is not None:
            fields.append("patch_status = ?")
            params.append(patch_status)
        if confidence is not None:
            fields.append("confidence = ?")
            params.append(confidence)
        if signature_type is not None:
            fields.append("signature_type = ?")
            params.append(signature_type)
        if root_cause is not None:
            fields.append("root_cause = ?")
            params.append(_encrypt(root_cause))
        if fix_applied is not None:
            fields.append("fix_applied = ?")
            params.append(_encrypt(fix_applied))
        if security_impact is not None:
            fields.append("security_impact = ?")
            params.append(_encrypt(security_impact))
        if waf_rule_file is not None:
            fields.append("waf_rule_file = ?")
            params.append(waf_rule_file)
        if deploy_status is not None:
            fields.append("deploy_status = ?")
            params.append(deploy_status)
        if run_start_time is not None:
            fields.append("run_start_time = ?")
            params.append(run_start_time)

        if fields:
            sql = f"UPDATE system_state SET {', '.join(fields)} WHERE id = 1"
            cursor.execute(sql, params)  # nosemgrep: python.sqlalchemy.security.sqlalchemy-execute-raw-query.sqlalchemy-execute-raw-query
    invalidate_state_cache()


def insert_log(agent, msg, status, timestamp):
    with db_conn() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO telemetry_logs (timestamp, agent, msg, status) VALUES (?, ?, ?, ?)",
            (timestamp, agent, msg, status),
        )
        log_id = cursor.lastrowid
    invalidate_state_cache()
    return log_id


def get_full_state():
    global _state_cache, _state_cache_time
    if _state_cache and (time.time() - _state_cache_time < 0.3):
        return _state_cache

    with db_conn(row_factory=sqlite3.Row) as conn:
        state_row = conn.execute("SELECT * FROM system_state WHERE id = 1").fetchone()
        if not state_row:
            return {}
        logs = conn.execute(
            "SELECT timestamp as time, agent, msg, status "
            "FROM (SELECT * FROM telemetry_logs ORDER BY id DESC LIMIT 100) ORDER BY id ASC"
        ).fetchall()
        success_rate = _compute_success_rate(conn)

    mttr_seconds = state_row["metric_mttr_seconds"] or 0.0
    state = dict(state_row)
    state.pop("metric_mttr_seconds")

    for field in ("code_before", "code_after", "root_cause", "fix_applied", "security_impact"):
        if state.get(field):
            state[field] = _decrypt(state[field])

    state["metrics"] = {
        "critical": state.pop("metric_critical"),
        "success_rate": success_rate,
        "active_agents": state.pop("metric_active_agents"),
        "mttr_seconds": mttr_seconds,
        "mttr_display": f"{mttr_seconds}s" if mttr_seconds > 0 else "---",
    }
    state["logs"] = [dict(log) for log in logs]

    _state_cache = state
    _state_cache_time = time.time()
    return state


def invalidate_state_cache():
    global _state_cache, _state_cache_time
    _state_cache = None
    _state_cache_time = 0.0
