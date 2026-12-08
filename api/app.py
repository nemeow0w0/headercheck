"""headercheck api: takes scan requests and stores results in Postgres.

Public
  GET  /live                         process is up (liveness)
  GET  /health                       database reachable (readiness)
  POST /api/scans      {"url": ...}  queue a scan, returns 202 {id, status}
  GET  /api/scans?limit=20           latest scans
  GET  /api/scans/<id>               one scan with full result

Internal (worker only, header X-Worker-Token must match WORKER_TOKEN)
  POST /internal/jobs/claim          take the oldest pending scan (204 = none)
  POST /internal/jobs/<id>/result    save the worker's result

Database settings come from the standard libpq variables:
PGHOST, PGPORT, PGUSER, PGPASSWORD, PGDATABASE
"""
import hmac
import ipaddress
import os
import socket
import threading
import time
from urllib.parse import urlsplit

import psycopg
from flask import Flask, jsonify, request
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

APP_VERSION = os.environ.get("APP_VERSION", "dev")
WORKER_TOKEN = os.environ.get("WORKER_TOKEN", "")
# hosts that may be scanned even though they resolve to a private IP (e.g. your own lab)
ALLOWED_PRIVATE_HOSTS = {
    h.strip().lower()
    for h in os.environ.get("ALLOWED_PRIVATE_HOSTS", "").split(",")
    if h.strip()
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id          BIGSERIAL PRIMARY KEY,
    url         TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'pending',
    grade       TEXT,
    score       INT,
    result      JSONB,
    error       TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ
)
"""

app = Flask(__name__)
db_ready = threading.Event()


def log(message):
    print(message, flush=True)


def connect():
    return psycopg.connect("", connect_timeout=3, row_factory=dict_row)


def init_db():
    """Create the table, retrying every 3 seconds until Postgres answers."""
    while True:
        try:
            with connect() as conn:
                conn.execute(SCHEMA)
            db_ready.set()
            log("database ready")
            return
        except psycopg.Error as err:
            log(f"database not ready: {err}".strip())
            time.sleep(3)


def check_url(raw):
    """Return a reason the URL is not allowed, or None if it is fine."""
    if not isinstance(raw, str) or not raw.strip() or len(raw) > 2000:
        return "url must be a non-empty string (max 2000 chars)"
    parts = urlsplit(raw.strip())
    if parts.scheme not in ("http", "https"):
        return "only http:// and https:// are allowed"
    try:
        host = parts.hostname
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return "invalid port"
    if not host:
        return "url has no host"
    if host.lower() in ALLOWED_PRIVATE_HOSTS:
        return None
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return "host not found"
    for info in infos:
        ip = ipaddress.ip_address(str(info[4][0]).split("%")[0])
        if not ip.is_global:
            # blocks 127.0.0.1, 10.x, 172.16-31.x, 192.168.x, 169.254.x (cloud metadata) ...
            return f"address not allowed: {ip}"
    return None


def worker_authorized():
    token = request.headers.get("X-Worker-Token", "")
    return bool(WORKER_TOKEN) and hmac.compare_digest(token, WORKER_TOKEN)


@app.errorhandler(psycopg.Error)
def database_error(err):
    log(f"database error: {err}".strip())
    return jsonify(error="database unavailable"), 503


@app.get("/live")
def live():
    return jsonify(status="ok")


@app.get("/health")
def health():
    if not db_ready.is_set():
        return jsonify(status="starting"), 503
    with connect() as conn:
        conn.execute("SELECT 1")
    return jsonify(status="ok", version=APP_VERSION)


@app.post("/api/scans")
def create_scan():
    body = request.get_json(silent=True) or {}
    url = body.get("url")
    problem = check_url(url)
    if problem:
        return jsonify(error=problem), 400
    with connect() as conn:
        row = conn.execute(
            "INSERT INTO scans (url) VALUES (%s) RETURNING id, status",
            (str(url).strip(),),
        ).fetchone()
    return jsonify(row), 202


@app.get("/api/scans")
def list_scans():
    limit = max(1, min(request.args.get("limit", default=20, type=int), 100))
    with connect() as conn:
        rows = conn.execute(
            "SELECT id, url, status, grade, score, created_at "
            "FROM scans ORDER BY id DESC LIMIT %s",
            (limit,),
        ).fetchall()
    return jsonify(data=rows)


@app.get("/api/scans/<int:scan_id>")
def get_scan(scan_id):
    with connect() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = %s", (scan_id,)).fetchone()
    if row is None:
        return jsonify(error="not found"), 404
    return jsonify(row)


@app.post("/internal/jobs/claim")
def claim_job():
    if not worker_authorized():
        return jsonify(error="forbidden"), 403
    with connect() as conn:
        row = conn.execute(
            """
            UPDATE scans SET status = 'running'
            WHERE id = (
                SELECT id FROM scans WHERE status = 'pending'
                ORDER BY id FOR UPDATE SKIP LOCKED LIMIT 1
            )
            RETURNING id, url
            """
        ).fetchone()
    if row is None:
        return "", 204
    return jsonify(row)


@app.post("/internal/jobs/<int:scan_id>/result")
def save_result(scan_id):
    if not worker_authorized():
        return jsonify(error="forbidden"), 403
    body = request.get_json(silent=True) or {}
    error = body.get("error")
    result = body.get("result")
    with connect() as conn:
        cur = conn.execute(
            """
            UPDATE scans
            SET status = %s, grade = %s, score = %s, result = %s, error = %s,
                finished_at = now()
            WHERE id = %s AND status = 'running'
            """,
            (
                "failed" if error else "done",
                body.get("grade"),
                body.get("score"),
                Jsonb(result) if result is not None else None,
                error,
                scan_id,
            ),
        )
    if cur.rowcount == 0:
        return jsonify(error="job is not running"), 409
    return jsonify(status="saved")


threading.Thread(target=init_db, daemon=True).start()
