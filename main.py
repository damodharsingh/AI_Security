# ==========================================================
# Baldota Enterprise AI Security Surveillance Platform
# Phase 1 — Backend + Database + Frontend
#
# Backend  : FastAPI (single file)
# Database : PostgreSQL (psycopg2, raw SQL)
# Auth     : BNest SSO (inlined below; was bnest.py)
# Frontend : index.html (plain HTML/CSS/JS)
# Email    : internal SMTP relay
#
# SCOPE NOTE: this platform does NOT do any AI detection. It RECEIVES alert
# events from an external detection service that POSTs to /api/alerts/ingest,
# and routes them to the right people by email. No RTSP stream is ever opened
# by this process, which is what keeps the web tier light at 250-350 cameras.
#
# The database and every table are created automatically on first run, on any
# machine — see ensure_database() and init_db(). There is never a manual
# CREATE DATABASE or CREATE TABLE step.
# ==========================================================

import base64
import hashlib
import hmac
import io
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import signal
import smtplib
import socket
import ssl
import subprocess
import sys
import threading
import time
import uuid
from contextlib import asynccontextmanager, contextmanager
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from email.mime.base import MIMEBase
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email import encoders
from email.utils import formataddr
from typing import List, Optional
from urllib.parse import urlparse

# Absolute path to the folder holding this file (index.html lives next to it),
# so static files resolve no matter which directory the server is started from.
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# ==========================================================
# CONFIGURATION LOADING (.env)
# ----------------------------------------------------------
# Every credential, host, URL and environment-specific path lives in the .env
# file next to this module -- never hard-coded below. load_dotenv() copies those
# key=value pairs into os.environ, and `override=False` means a real environment
# variable (set by the OS, Docker, systemd, ...) always wins over the file.
#
# SECURITY: .env holds secrets. Keep it out of version control (.gitignore).
# ==========================================================

try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(BASE_DIR, ".env"), override=False)
except Exception as _dotenv_err:
    # Fallback parser so the .env file still works without python-dotenv.
    print(f"[config] python-dotenv unavailable ({_dotenv_err}); using fallback .env parser")
    _env_file = os.path.join(BASE_DIR, ".env")
    if os.path.exists(_env_file):
        with open(_env_file, "r", encoding="utf-8") as _fh:
            for _line in _fh:
                _line = _line.strip()
                if not _line or _line.startswith("#") or "=" not in _line:
                    continue
                _k, _v = _line.split("=", 1)
                os.environ.setdefault(_k.strip(), _v.strip())


def _env(name, default=None):
    """Read a setting from the environment, falling back to `default`.
    Treats an empty value the same as "not set"."""
    val = os.environ.get(name)
    return val if val not in (None, "") else default


def _env_bool(name, default: bool) -> bool:
    """Read a true/false setting (accepts 1/true/yes/on, case-insensitive)."""
    val = os.environ.get(name)
    if val is None or val == "":
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def _env_int(name, default: int) -> int:
    """Read an integer setting, ignoring malformed values."""
    try:
        return int(str(_env(name, default)).strip())
    except (TypeError, ValueError):
        return int(default)


def _env_required(name):
    """Read a setting that MUST be present in .env (secrets with no safe
    default). Returns None and warns instead of crashing, so the app can still
    boot and report the misconfiguration on the affected feature only."""
    val = _env(name)
    if val in (None, ""):
        print(f"[config] WARNING: required setting '{name}' is missing from .env")
        return None
    return val


def _env_list(name, default: List[str]) -> List[str]:
    """Read a comma-separated list setting (e.g. CORS origins)."""
    raw = _env(name)
    if not raw:
        return list(default)
    return [item.strip() for item in raw.split(",") if item.strip()]


import psycopg2
import psycopg2.extras
import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)  # suppress self-signed TLS cert warnings from cameras
from fastapi import (
    BackgroundTasks, Body, Depends, FastAPI, File, Form, HTTPException, Query,
    Request, Response, UploadFile, status,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field, ValidationError, model_validator

# ==========================================================
# BNest EMPLOYEE LOGIN VERIFICATION  (inlined; was bnest.py)
# ----------------------------------------------------------
# Login flow (see authenticate_employee / /api/auth/login):
#   1. The login identifier is sent to BNest as an employee code + password.
#   2. If BNest verifies it (StatusCode MSPLS00), the canonical employee code
#      from the response is matched against users_master.bnest_employee_id --
#      ONLY employee codes saved on the Users page may open this application.
#   3. If BNest rejects the credentials, the app falls back to the local
#      password (so roster logins like superadmin keep working).
#   4. If BNest itself is unreachable, login fails -- no local fallback. An
#      outage must never widen who can get in.
# Same protocol and function names as the contract-review app's bnest.py, so
# the same .env values drop straight in. .env is already loaded at the top of
# this module, so these read the populated environment directly.
# ==========================================================

# API endpoint that validates an employee's ID + password.
BNEST_LOGIN_API_URL = _env("BNest_LOGIN_API_URL")
# HTTP Basic-Auth pair for app-to-API authentication (NOT the employee's login).
BNEST_API_BASIC_USER = _env("BNest_API_BASIC_USER")
BNEST_API_BASIC_PASSWORD = _env("BNest_API_BASIC_PASSWORD")
# Seconds to wait for BNest before treating it as unreachable.
try:
    BNEST_LOGIN_TIMEOUT = int(_env("BNest_LOGIN_TIMEOUT", 15))
except (TypeError, ValueError):
    BNEST_LOGIN_TIMEOUT = 15
# The status code BNest returns when the credentials are valid.
SUCCESS_STATUS = _env("BNest_SUCCESS_STATUS", "MSPLS00")


def _bnest_basic_auth_header() -> str:
    """Build the Basic-Auth header from the configured app credentials."""
    token = base64.b64encode(
        f"{BNEST_API_BASIC_USER}:{BNEST_API_BASIC_PASSWORD}".encode("ascii")
    ).decode("ascii")
    return f"Basic {token}"


def _bnest_normalize_status_code(data: dict) -> str:
    for key in ("StatusCode", "statusCode", "status_code", "Status"):
        val = data.get(key)
        if val is not None and str(val).strip():
            return str(val).strip().upper()
    return ""


def bnest_is_configured() -> bool:
    """True when BNest has everything it needs to be called."""
    return bool(BNEST_LOGIN_API_URL and BNEST_API_BASIC_USER and BNEST_API_BASIC_PASSWORD)


def verify_bnest_employee(employee_id: str, password: str):
    """Verify employee credentials against the BNest Login API.

    Returns (success, response_payload, error_message):
      - (True,  dict, "")     -> BNest verified the employee
      - (False, dict, msg)    -> BNest answered but rejected the credentials
      - (False, None, msg)    -> BNest unreachable / bad response (no fallback)

    The payload being None is the signal for "could not verify", which is what
    keeps the caller from falling back to a local password during an outage.
    """
    employee_id = (employee_id or "").strip()
    if not employee_id or not password:
        return False, None, "Employee ID and password are required"

    # Misconfiguration must not look like "wrong password": returning None as
    # the payload signals "could not verify" so the caller does not fall back.
    if not bnest_is_configured():
        logger.error(
            "BNest is not configured: set BNest_LOGIN_API_URL, BNest_API_BASIC_USER "
            "and BNest_API_BASIC_PASSWORD in .env"
        )
        return False, None, "Login service is not configured. Please contact IT support."

    payload = {"EMPCODE": employee_id, "Password": password}
    headers = {
        "Content-Type": "application/json",
        "Authorization": _bnest_basic_auth_header(),
    }
    try:
        resp = requests.post(
            BNEST_LOGIN_API_URL,
            json=payload,
            headers=headers,
            timeout=BNEST_LOGIN_TIMEOUT,
        )
        # The request body is never logged, so passwords stay out of logs.
        logger.debug("BNest login API response status=%s", resp.status_code)
        resp.raise_for_status()
    except requests.RequestException as exc:
        if getattr(exc, "response", None) is not None:
            logger.warning(
                "BNest login API request failed: %s; status=%s",
                exc,
                exc.response.status_code,
            )
        else:
            logger.warning("BNest login API request failed: %s", exc)
        return False, None, "Unable to verify credentials. Please try again later."

    try:
        data = resp.json()
    except ValueError:
        return False, None, "Invalid response from authentication service."

    if not isinstance(data, dict):
        return False, None, "Invalid response from authentication service."

    if _bnest_normalize_status_code(data) != SUCCESS_STATUS:
        msg = (
            data.get("StatusMessage")
            or data.get("statusMessage")
            or data.get("Message")
            or data.get("message")
            or "Invalid employee ID or password"
        )
        return False, data, str(msg).strip()

    return True, data, ""


def extract_employee_code(api_data: dict, fallback: str) -> str:
    """Prefer the canonical employee code from the API response when present."""
    for key in ("EMPCODE", "EmpCode", "empCode", "EmployeeCode", "employee_id"):
        val = (api_data or {}).get(key)
        if val is not None and str(val).strip():
            if isinstance(val, (int, float)):
                return str(int(val))
            return str(val).strip()
    return (fallback or "").strip()


def extract_profile(api_data: dict) -> dict:
    """Pull the optional profile fields BNest returns, normalized.

    Used to keep users_master in step with BNest on every sign-in, so a name or
    email change in the HR system does not have to be re-entered here.
    """
    api_data = api_data or {}

    def first(*keys):
        for key in keys:
            val = api_data.get(key)
            if val is None:
                continue
            if isinstance(val, (int, float)):
                return str(int(val))
            text = str(val).strip()
            if text:
                return text
        return ""

    return {
        "full_name": first("EMPNAME", "EmpName", "empName", "EmployeeName", "Name", "full_name"),
        "email": first("EMAIL", "Email", "email", "EmailId", "EMAILID", "email_id"),
        "department": first("DEPARTMENT", "Department", "department", "DEPTNAME", "DeptName"),
        "phone": first("MOBILE", "Mobile", "mobile", "PHONE", "Phone", "ContactNo"),
    }

# ==========================================================
# LOGGING
# ==========================================================

LOG_LEVEL = _env("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="[%(asctime)s] %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("surveillance")

# ==========================================================
# DATABASE CONFIGURATION
# ==========================================================

# Connection details come from .env. The password is a secret, so it has no
# in-code default.
DB_HOST = _env("DB_HOST", "localhost")
DB_PORT = _env("DB_PORT", "5432")
DB_NAME = _env("DB_NAME", "AI_SECURITY_DB")
DB_USER = _env("DB_USER", "postgres")
DB_PASS = _env_required("DB_PASS")


def get_db_connection():
    """Create and return a new psycopg2 connection."""
    return psycopg2.connect(
        host=DB_HOST,
        port=DB_PORT,
        dbname=DB_NAME,
        user=DB_USER,
        password=DB_PASS,
    )


@contextmanager
def db_cursor(dict_rows: bool = True, commit: bool = False):
    """Connection + cursor as a context manager.

    Every endpoint uses this so a connection can never be leaked on an error
    path, and so a failed write is always rolled back rather than left half
    applied.
    """
    conn = get_db_connection()
    factory = psycopg2.extras.RealDictCursor if dict_rows else None
    cur = conn.cursor(cursor_factory=factory)
    try:
        yield cur
        if commit:
            conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        cur.close()
        conn.close()


# ==========================================================
# APPLICATION SETTINGS
# ==========================================================

# Signs nothing on its own today, but is the seam for any future signed value.
SECRET_KEY = _env("SECRET_KEY", "")

SITE_BASE_URL = _env("SITE_BASE_URL", "http://0.0.0.0:8000").rstrip("/")

# Session lifetime. Defaults to one working shift.
SESSION_HOURS = _env_int("SESSION_HOURS", 8)
SESSION_COOKIE_NAME = "surveillance_session"
# Set True once the deployment is behind HTTPS, so the cookie is never sent
# over plaintext.
SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", False)

# First Super Admin, created automatically so there is always a way in.
BOOTSTRAP_ADMIN_ID = _env("BOOTSTRAP_ADMIN_ID", "superadmin")
BOOTSTRAP_ADMIN_EMAIL = _env("BOOTSTRAP_ADMIN_EMAIL", "admin@baldota.local")
BOOTSTRAP_ADMIN_NAME = _env("BOOTSTRAP_ADMIN_NAME", "Super Admin")
BOOTSTRAP_ADMIN_PASSWORD = _env("BOOTSTRAP_ADMIN_PASSWORD")

# When True, a BNest rejection falls back to the local password. Keep it on
# until every real user has a BNest identity, then turn it off.
AUTH_ALLOW_LOCAL_FALLBACK = _env_bool("AUTH_ALLOW_LOCAL_FALLBACK", True)
# "bnest" calls the real API; "local" checks local passwords only (development).
AUTH_ADAPTER = _env("AUTH_ADAPTER", "bnest").lower()

# --- Incident behaviour (the "one alert per truck / per fire" rule) -------
# Fallbacks used when an alert type does not override them.
ALERT_DEFAULT_DEDUP_WINDOW_SECONDS = _env_int("ALERT_DEFAULT_DEDUP_WINDOW_SECONDS", 300)
ALERT_DEFAULT_AUTO_CLOSE_SECONDS = _env_int("ALERT_DEFAULT_AUTO_CLOSE_SECONDS", 300)

# --- Camera health -------------------------------------------------------
CAMERA_HEALTH_CHECK_TIMEOUT = _env_int("CAMERA_HEALTH_CHECK_TIMEOUT", 5)
CAMERA_HEALTH_INTERVAL_SECONDS = _env_int("CAMERA_HEALTH_INTERVAL_SECONDS", 300)
CAMERA_HEARTBEAT_SECONDS = _env_int("CAMERA_HEARTBEAT_SECONDS", 3600)
CAMERA_HEALTH_RETENTION_DAYS = _env_int("CAMERA_HEALTH_RETENTION_DAYS", 30)

# --- Live view (on-demand RTSP -> MJPEG via ffmpeg) ----------------------
# The platform never holds streams open by itself. Live view is strictly
# on-demand: one ffmpeg process is started only while a person is watching a
# single camera, and killed the instant they close the view. This keeps the
# feature compatible with the "do not decode 300 streams" design.
#
# ffmpeg must be installed on the server. FFMPEG_PATH may be just "ffmpeg" (on
# PATH) or an absolute path to the binary.
FFMPEG_PATH = _env("FFMPEG_PATH", "ffmpeg")
LIVE_VIEW_ENABLED = _env_bool("LIVE_VIEW_ENABLED", True)
# Frames per second to pull from the camera. Lower is lighter on CPU/bandwidth.
LIVE_VIEW_FPS = _env_int("LIVE_VIEW_FPS", 10)
# Cap the width so a 4K camera does not push 4K JPEGs to the browser. Height is
# scaled to keep the aspect ratio.
LIVE_VIEW_MAX_WIDTH = _env_int("LIVE_VIEW_MAX_WIDTH", 1280)
# JPEG quality, 2 (best) .. 31 (worst) in ffmpeg's scale.
LIVE_VIEW_QUALITY = _env_int("LIVE_VIEW_QUALITY", 7)
# Hard ceiling on a single viewing session, so an orphaned browser tab cannot
# keep an ffmpeg process (and the camera connection) alive forever. The browser
# transparently reconnects if the user is still watching.
LIVE_VIEW_MAX_SECONDS = _env_int("LIVE_VIEW_MAX_SECONDS", 300)

# Background maintenance loop cadence.
SCHEDULER_TICK_SECONDS = _env_int("SCHEDULER_TICK_SECONDS", 60)
ENABLE_SCHEDULER = _env_bool("ENABLE_SCHEDULER", True)

# Ingestion API key for the external AI detection service.
INGEST_API_KEY = _env("INGEST_API_KEY")
INGEST_CLIENT_NAME = _env("INGEST_CLIENT_NAME", "ai-detection-service")

# --- Detection snapshots -------------------------------------------------
# The standalone detection worker (detector.py) writes a JPEG snapshot for
# every alert it raises into this folder, and reports its URL as
# /snapshots/<file>. The web tier serves that folder read-only. Both processes
# run on the same host today, so a shared local folder is all that is needed;
# point this at a network share when the worker moves to its own box.
SNAPSHOT_DIR = _env("SNAPSHOT_DIR", os.path.join(BASE_DIR, "snapshots"))
# The detection worker publishes a continuously-updated annotated JPEG per
# camera here; the live view streams these so the browser sees the same boxes
# the models draw. When no fresh annotated frame exists (feature off, or the
# worker is not running), live view falls back to the raw ffmpeg transcode.
LIVE_FRAME_DIR = _env("LIVE_FRAME_DIR", os.path.join(SNAPSHOT_DIR, "live"))
# An annotated frame older than this many seconds is considered stale, so the
# feed falls back to the raw stream rather than freezing on the last box.
LIVE_ANNOTATED_MAX_AGE = _env_int("LIVE_ANNOTATED_MAX_AGE", 12)
# --- Test clip (workflow testing) ----------------------------------------
# A single uploaded video file can be registered as an ordinary camera so the
# entire pipeline -- detection, alerts, history, notifications and live view --
# can be exercised end to end without a real RTSP feed. Uploaded clips are
# stored here; the detection worker reads the file exactly as it would an RTSP
# URL (OpenCV's VideoCapture accepts a local path). See upload_test_clip().
TEST_CLIP_DIR = _env("TEST_CLIP_DIR", os.path.join(BASE_DIR, "test_clips"))
# Fixed identifiers so there is always exactly one reusable test camera/plant;
# re-uploading simply swaps the file behind the same camera.
TEST_PLANT_CODE = "TESTLAB"
TEST_CLIP_CAMERA_CODE = "TEST_CLIP"
TEST_CLIP_EXTENSIONS = (".mp4", ".mov", ".avi", ".mkv", ".webm", ".m4v")

for _d in (SNAPSHOT_DIR, LIVE_FRAME_DIR, TEST_CLIP_DIR):
    try:
        os.makedirs(_d, exist_ok=True)
    except OSError as _snap_err:
        print(f"[config] WARNING: could not create directory {_d}: {_snap_err}")

# --- Recording -----------------------------------------------------------
# The recording worker (recorder.py) writes MP4 segments here.
# Sub-structure: {RECORDING_DIR}/{camera_id}/{YYYY-MM-DD}/{HH-MM-SS}.mp4
RECORDING_DIR = _env("RECORDING_DIR", os.path.join(BASE_DIR, "recordings"))
RECORDING_SEGMENT_MINUTES = _env_int("RECORDING_SEGMENT_MINUTES", 60)
RECORDING_DEFAULT_RETENTION_DAYS = _env_int("RECORDING_DEFAULT_RETENTION_DAYS", 30)
ENABLE_RECORDING = _env_bool("ENABLE_RECORDING", True)

try:
    os.makedirs(RECORDING_DIR, exist_ok=True)
except OSError as _rec_err:
    print(f"[config] WARNING: could not create recording directory {RECORDING_DIR}: {_rec_err}")

# --- Server network / direct camera discovery ----------------------------
# Used by the camera-config tab to scan for cameras plugged into the switch.
# UPDATE THESE VALUES when deploying to a new server.
SERVER_HOST_IP = _env("SERVER_HOST_IP", "10.10.3.49")
SERVER_SUBNET_MASK = _env("SERVER_SUBNET_MASK", "255.255.255.192")
CAMERA_SUBNET = _env("CAMERA_SUBNET", "10.10.3.0/26")
CAMERA_IP_SCAN_START = _env("CAMERA_IP_SCAN_START", "10.10.3.1")
CAMERA_IP_SCAN_END = _env("CAMERA_IP_SCAN_END", "10.10.3.62")
NETWORK_SCAN_INTERVAL_SECONDS = _env_int("NETWORK_SCAN_INTERVAL_SECONDS", 60)

# --- Switch port configuration -------------------------------------------
# Set these to match the actual switch you are using.
# SWITCH_POE_PORTS  : number of PoE ports (cameras plug here, powered by switch)
# SWITCH_UPLINK_PORTS: number of uplink ports (connects to main router/switch)
# When you upgrade to a 32-port or 64-port switch, just change these two values.
SWITCH_POE_PORTS    = _env_int("SWITCH_POE_PORTS", 4)      # CP Plus 6-port: 4 PoE
SWITCH_UPLINK_PORTS = _env_int("SWITCH_UPLINK_PORTS", 2)   # CP Plus 6-port: 2 uplink
SWITCH_MODEL        = _env("SWITCH_MODEL", "CP Plus CP-DNW-GPU4C2-48G")

# --- Camera discovery subnets -------------------------------------------
# CP Plus cameras ship with a factory default IP of 192.168.1.188 (or similar).
# This is a DIFFERENT subnet from your server (10.10.3.x).
# CAMERA_DISCOVERY_SUBNETS lists additional subnets to scan so cameras on
# their factory-default IP are found and shown in Camera Config.
# Format: comma-separated CIDR ranges, e.g. "192.168.1.0/24,10.10.2.0/24"
# After you change a camera's IP to your main subnet it will appear there.
# Leave blank to scan only CAMERA_SUBNET.
CAMERA_DISCOVERY_SUBNETS_RAW = _env("CAMERA_DISCOVERY_SUBNETS", "192.168.1.0/24")
CAMERA_DISCOVERY_SUBNETS: list = [
    s.strip() for s in CAMERA_DISCOVERY_SUBNETS_RAW.split(",") if s.strip()
]

# ONVIF port for CP Plus cameras. The standard ONVIF port is 80, but CP Plus
# (Dahua OEM) uses port 8000 for its device management service.
ONVIF_PORT = _env_int("ONVIF_PORT", 8000)

# --- Daily breach report (Excel digest) ----------------------------------
# A once-a-day spreadsheet of the previous day's alerts. Super Admins get every
# plant; each Plant Head gets their own plant only. Sent after this local hour.
DAILY_REPORT_ENABLED = _env_bool("DAILY_REPORT_ENABLED", True)
DAILY_REPORT_HOUR = _env_int("DAILY_REPORT_HOUR", 7)

# ==========================================================
# EMAIL / SMTP CONFIGURATION
#   All values come from .env -- the mail password is a secret and has NO
#   in-code default. Every alert email leaves through send_alert_email(), so
#   swapping the relay never touches a call site.
# ==========================================================

SMTP_HOST = _env("SMTP_HOST")
SMTP_PORT = _env_int("SMTP_PORT", 587)
SMTP_USER = _env("SMTP_USER")
SMTP_PASSWORD = _env("SMTP_PASSWORD")
SMTP_FROM = _env("SMTP_FROM", "no-reply@baldota.local")
SMTP_FROM_NAME = _env("SMTP_FROM_NAME", "Baldota Security Alerts")
SMTP_USE_TLS = _env_bool("SMTP_USE_TLS", True)
SMTP_USE_SSL = _env_bool("SMTP_USE_SSL", False)
SMTP_SSL_VERIFY = _env_bool("SMTP_SSL_VERIFY", False)
SMTP_TIMEOUT = _env_int("SMTP_TIMEOUT", 20)

# TLS and SSL are mutually exclusive; TLS wins if both were set by mistake.
if SMTP_USE_TLS and SMTP_USE_SSL:
    SMTP_USE_SSL = False

# When True, sending is short-circuited and the message is logged instead. This
# is also what happens automatically when SMTP_HOST is blank, so the platform
# is fully usable before the relay details arrive.
DISABLE_EMAIL = _env_bool("DISABLE_EMAIL", False)

# ==========================================================
# ENUMERATED VALUES
#   Kept as plain TEXT columns with CHECK constraints rather than native
#   PostgreSQL ENUM types: adding a value to a PG enum needs raw DDL that
#   cannot run inside a transaction, which makes the "extensible catalog"
#   requirement painful. TEXT + CHECK gives the same validation and stays easy
#   to extend.
# ==========================================================

SEVERITIES = ("critical", "high", "medium", "low")
# Higher number = more urgent, so "at this severity or above" is one compare.
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

ALERT_STATUSES = ("new", "acknowledged", "in_progress", "resolved", "false_positive")
CAMERA_STATUSES = ("active", "inactive", "maintenance")
STREAM_STATUSES = ("online", "offline")
PLANT_TYPES = ("manufacturing", "corporate")
MODULES = ("cameras", "alerts", "users", "plants", "reports", "plate_colors")
ROLE_NAMES = ("superadmin", "admin", "planthead", "plantit", "security")

# The five feature flags every module carries in both role_permission (the
# per-role template) and user_permission (the per-user effective set).
PERM_FLAGS = ("can_view", "can_edit", "can_delete", "can_acknowledge_alert", "can_export")

# Why a person was emailed, recorded on notification_log.reason.
REASON_ASSIGNED_SECURITY = "assigned_security"
REASON_PLANT_HEAD = "plant_head"
REASON_SUPER_ADMIN = "super_admin"


def severity_rank(value: str) -> int:
    return SEVERITY_RANK.get((value or "").lower(), 0)


def utcnow() -> datetime:
    """Timezone-aware current time. All timestamps are stored as TIMESTAMPTZ."""
    return datetime.now(timezone.utc)


# ==========================================================
# DATABASE BOOTSTRAP
# ==========================================================

def ensure_database():
    """CREATE DATABASE if it does not exist yet.

    This is the step that makes the project runnable on a brand-new machine
    where "my database will not be there": we connect to the 'postgres'
    maintenance database (you cannot create a database from inside itself) and
    create ours if absent.

    CREATE DATABASE copies template1 by default, and PostgreSQL refuses when any
    other session is connected to it -- a single idle pgAdmin tab is enough to
    break a deploy. Copying template0 avoids that entirely, because template0
    disallows connections and so can never be busy.
    """
    try:
        conn = psycopg2.connect(
            host=DB_HOST, port=DB_PORT, dbname="postgres",
            user=DB_USER, password=DB_PASS, connect_timeout=10,
        )
    except psycopg2.OperationalError as exc:
        raise RuntimeError(
            f"Cannot reach PostgreSQL at {DB_HOST}:{DB_PORT} as user {DB_USER!r}.\n"
            f"  {exc}\n"
            f"Check DB_HOST / DB_PORT / DB_USER / DB_PASS in .env and that the "
            f"PostgreSQL service is running."
        ) from exc

    conn.set_isolation_level(psycopg2.extensions.ISOLATION_LEVEL_AUTOCOMMIT)
    cur = conn.cursor()
    try:
        cur.execute("SELECT 1 FROM pg_database WHERE datname = %s", (DB_NAME,))
        if cur.fetchone():
            logger.info("Database %r already exists", DB_NAME)
            return

        # The database name is an identifier, so it cannot be a bound parameter.
        # psycopg2's Identifier quotes it safely against injection.
        from psycopg2 import sql as _sql
        ident = _sql.Identifier(DB_NAME)

        attempts = [
            ("template0 + UTF8",
             _sql.SQL("CREATE DATABASE {} TEMPLATE template0 ENCODING 'UTF8'").format(ident)),
            ("template0",
             _sql.SQL("CREATE DATABASE {} TEMPLATE template0").format(ident)),
            ("server default",
             _sql.SQL("CREATE DATABASE {}").format(ident)),
        ]
        last_error = None
        for label, statement in attempts:
            try:
                cur.execute(statement)
                logger.info("Created database %r (from %s)", DB_NAME, label)
                return
            except psycopg2.errors.DuplicateDatabase:
                # Another process won the race, which is a success for us.
                logger.info("Database %r already exists", DB_NAME)
                return
            except psycopg2.Error as exc:
                last_error = exc
                logger.warning("CREATE DATABASE via %s failed: %s", label, exc)

        raise RuntimeError(
            f"Could not create database {DB_NAME!r}: {last_error}\n"
            f"If the message mentions template1 being in use, close any pgAdmin or "
            f"psql session attached to it. Otherwise confirm that user {DB_USER!r} "
            f"has the CREATEDB privilege."
        )
    finally:
        cur.close()
        conn.close()


# ==========================================================
# SCHEMA + SEED DATA
# ----------------------------------------------------------
# init_db() is idempotent: every statement is CREATE TABLE IF NOT EXISTS /
# CREATE INDEX IF NOT EXISTS / ALTER TABLE ADD COLUMN IF NOT EXISTS, and the
# seeds use ON CONFLICT DO NOTHING. That means it is safe to run on every
# startup, it upgrades a pre-existing database in place, and a brand-new machine
# comes up fully configured with no manual SQL.
# ==========================================================

SCHEMA_STATEMENTS = [

    # ---------- Roles and permissions ----------
    """
    CREATE TABLE IF NOT EXISTS role_master (
        role_id     SERIAL PRIMARY KEY,
        role_name   TEXT UNIQUE NOT NULL,
        description TEXT
    );
    """,

    # Module-level permissions, built now even though only Super Admin is fully
    # scoped today. Because every access check reads this table at runtime,
    # refining the other three roles later is an UPDATE, not a schema change.
    """
    CREATE TABLE IF NOT EXISTS role_permission (
        permission_id         SERIAL PRIMARY KEY,
        role_id               INTEGER NOT NULL REFERENCES role_master(role_id) ON DELETE CASCADE,
        module_name           TEXT NOT NULL,
        can_view              BOOLEAN DEFAULT FALSE,
        can_edit              BOOLEAN DEFAULT FALSE,
        can_delete            BOOLEAN DEFAULT FALSE,
        can_acknowledge_alert BOOLEAN DEFAULT FALSE,
        can_export            BOOLEAN DEFAULT FALSE,
        UNIQUE (role_id, module_name)
    );
    """,

    # ---------- Plants and zones ----------
    # plant_head_user_id is added as a foreign key further down: plant_master and
    # users_master reference each other, so one side has to be wired up after
    # both tables exist.
    """
    CREATE TABLE IF NOT EXISTS plant_master (
        plant_id            SERIAL PRIMARY KEY,
        plant_code          TEXT UNIQUE NOT NULL,
        plant_name          TEXT NOT NULL,
        plant_type          TEXT DEFAULT 'manufacturing'
                            CHECK (plant_type IN ('manufacturing','corporate')),
        address             TEXT,
        plant_head_user_id  INTEGER,
        is_active           BOOLEAN DEFAULT TRUE,
        created_at          TIMESTAMPTZ DEFAULT NOW()
    );
    """,

    """
    CREATE TABLE IF NOT EXISTS users_master (
        user_id           SERIAL PRIMARY KEY,
        bnest_employee_id TEXT UNIQUE NOT NULL,
        full_name         TEXT,
        email             TEXT,
        role_id           INTEGER REFERENCES role_master(role_id),
        plant_id          INTEGER REFERENCES plant_master(plant_id) ON DELETE SET NULL,
        department        TEXT,
        phone             TEXT,
        password_hash     TEXT,
        is_active         BOOLEAN DEFAULT TRUE,
        last_login        TIMESTAMPTZ,
        created_at        TIMESTAMPTZ DEFAULT NOW()
    );
    """,

    # Per-user effective permissions. Seeded from the role template when a user
    # is created or their role changes, then editable per individual. This is
    # the table every authorization check reads, so tuning one person never
    # affects anyone else who happens to share their role.
    # Defined after users_master because it has a foreign key to it.
    """
    CREATE TABLE IF NOT EXISTS user_permission (
        user_id               INTEGER NOT NULL REFERENCES users_master(user_id) ON DELETE CASCADE,
        module_name           TEXT NOT NULL,
        can_view              BOOLEAN DEFAULT FALSE,
        can_edit              BOOLEAN DEFAULT FALSE,
        can_delete            BOOLEAN DEFAULT FALSE,
        can_acknowledge_alert BOOLEAN DEFAULT FALSE,
        can_export            BOOLEAN DEFAULT FALSE,
        PRIMARY KEY (user_id, module_name)
    );
    """,

    """
    CREATE TABLE IF NOT EXISTS zone_master (
        zone_id             SERIAL PRIMARY KEY,
        plant_id            INTEGER NOT NULL REFERENCES plant_master(plant_id) ON DELETE CASCADE,
        zone_name           TEXT NOT NULL,
        zone_type           TEXT DEFAULT 'general'
                            CHECK (zone_type IN ('restricted','parking','general')),
        polygon_coordinates JSONB,
        description         TEXT,
        is_active           BOOLEAN DEFAULT TRUE,
        created_at          TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE (plant_id, zone_name)
    );
    """,

    # ---------- Cameras ----------
    """
    CREATE TABLE IF NOT EXISTS camera_brand_master (
        brand_id           SERIAL PRIMARY KEY,
        brand_name         TEXT UNIQUE NOT NULL,
        protocol_type      TEXT,
        stream_url_pattern TEXT,
        default_port       INTEGER DEFAULT 554,
        auth_type          TEXT,
        notes              TEXT
    );
    """,

    """
    CREATE TABLE IF NOT EXISTS camera_master (
        camera_id            SERIAL PRIMARY KEY,
        camera_name          TEXT NOT NULL,
        camera_code          TEXT DEFAULT '',
        rtsp_url             TEXT NOT NULL,
        brand_id             INTEGER REFERENCES camera_brand_master(brand_id),
        plant_id             INTEGER NOT NULL REFERENCES plant_master(plant_id) ON DELETE CASCADE,
        zone_id              INTEGER REFERENCES zone_master(zone_id) ON DELETE SET NULL,
        location_description TEXT,
        status               TEXT DEFAULT 'active'
                             CHECK (status IN ('active','inactive','maintenance')),
        installed_date       DATE,
        last_stream_status   TEXT DEFAULT '',
        last_checked_at      TIMESTAMPTZ,
        last_online_at       TIMESTAMPTZ,
        created_at           TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE (plant_id, camera_name)
    );
    """,

    # camera_code is optional, but must be unique when set so the detection
    # service can address a camera unambiguously.
    """
    CREATE UNIQUE INDEX IF NOT EXISTS uniq_camera_code_when_set
        ON camera_master (camera_code) WHERE camera_code <> '';
    """,

    "CREATE INDEX IF NOT EXISTS idx_camera_plant_status ON camera_master (plant_id, status);",

    # Whether a feed is even up is its own operational problem, separate from AI
    # alerting, so it is polled independently. A row is written only when the
    # status CHANGES plus a periodic heartbeat -- logging all 300 cameras every
    # 5 minutes would add ~86k rows a day for no extra information.
    """
    CREATE TABLE IF NOT EXISTS camera_health_log (
        health_id        BIGSERIAL PRIMARY KEY,
        camera_id        INTEGER NOT NULL REFERENCES camera_master(camera_id) ON DELETE CASCADE,
        checked_at       TIMESTAMPTZ DEFAULT NOW(),
        stream_status    TEXT NOT NULL CHECK (stream_status IN ('online','offline')),
        latency_ms       INTEGER,
        error_message    TEXT,
        is_status_change BOOLEAN DEFAULT TRUE
    );
    """,

    "CREATE INDEX IF NOT EXISTS idx_health_camera_time ON camera_health_log (camera_id, checked_at DESC);",

    # Many-to-many on purpose: a camera can have several assigned guards for
    # shift coverage, and a guard can cover several cameras. This table is how an
    # alert is routed to "only their 4-5 cameras".
    """
    CREATE TABLE IF NOT EXISTS camera_security_assignment (
        assignment_id SERIAL PRIMARY KEY,
        camera_id     INTEGER NOT NULL REFERENCES camera_master(camera_id) ON DELETE CASCADE,
        user_id       INTEGER NOT NULL REFERENCES users_master(user_id) ON DELETE CASCADE,
        shift         TEXT DEFAULT '',
        is_active     BOOLEAN DEFAULT TRUE,
        created_at    TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE (camera_id, user_id, shift)
    );
    """,

    # ---------- Per-camera AI feature configuration ----------
    # One row per (camera, feature). is_enabled is the on/off toggle the Live
    # view page shows; roi_polygon is the drawn coverage area (a list of
    # [x,y] points normalised to 0..1 so it survives any display scaling), and
    # for the theft feature it is the guard box. params holds per-camera
    # tunables (crowd size, parking dwell time, sensitivity...). The standalone
    # detection worker reads this table to know what to run where.
    """
    CREATE TABLE IF NOT EXISTS camera_feature_config (
        config_id      SERIAL PRIMARY KEY,
        camera_id      INTEGER NOT NULL REFERENCES camera_master(camera_id) ON DELETE CASCADE,
        feature_code   TEXT NOT NULL,
        is_enabled     BOOLEAN DEFAULT FALSE,
        roi_polygon    JSONB,
        min_confidence NUMERIC(4,3),
        params         JSONB,
        updated_by     INTEGER REFERENCES users_master(user_id) ON DELETE SET NULL,
        updated_at     TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE (camera_id, feature_code)
    );
    """,

    "CREATE INDEX IF NOT EXISTS idx_feature_cfg_enabled ON camera_feature_config (feature_code, is_enabled);",
    "CREATE INDEX IF NOT EXISTS idx_feature_cfg_camera ON camera_feature_config (camera_id);",

    # ---------- Alert catalog ----------
    # A small, rarely-changing catalog kept separate from the high-volume event
    # log, so the busy table stays lean and indexable.
    """
    CREATE TABLE IF NOT EXISTS alert_type_master (
        alert_type_id          SERIAL PRIMARY KEY,
        code                   TEXT UNIQUE NOT NULL,
        alert_type_name        TEXT NOT NULL,
        severity_level         TEXT DEFAULT 'medium'
                               CHECK (severity_level IN ('critical','high','medium','low')),
        description            TEXT,
        is_active              BOOLEAN DEFAULT TRUE,
        dedup_window_seconds   INTEGER,
        auto_close_seconds     INTEGER,
        renotify_after_seconds INTEGER
    );
    """,

    # ---------- Plate colour master ----------
    # Each colour carries a direction message the external display scrolls when
    # that plate colour is detected. Managed from Master data -> Plate colors.
    """
    CREATE TABLE IF NOT EXISTS plate_color_master (
        plate_color_id   SERIAL PRIMARY KEY,
        color_code       TEXT UNIQUE NOT NULL,
        color_name       TEXT NOT NULL,
        direction_text   TEXT,
        hex_color        TEXT DEFAULT '#888888',
        is_active        BOOLEAN DEFAULT TRUE,
        created_at       TIMESTAMPTZ DEFAULT NOW(),
        updated_at       TIMESTAMPTZ DEFAULT NOW()
    );
    """,

    # ---------- Alert incidents ----------
    # One row is one real-world OCCURRENCE, not one detection frame. The
    # detection service reports the same condition on every frame it still sees
    # it, so a truck parked for 20 minutes would otherwise create thousands of
    # rows and thousands of emails. See ingest_detection().
    """
    CREATE TABLE IF NOT EXISTS alert_log (
        alert_id             BIGSERIAL PRIMARY KEY,
        camera_id            INTEGER NOT NULL REFERENCES camera_master(camera_id) ON DELETE CASCADE,
        alert_type_id        INTEGER NOT NULL REFERENCES alert_type_master(alert_type_id),
        plant_id             INTEGER NOT NULL REFERENCES plant_master(plant_id) ON DELETE CASCADE,
        zone_id              INTEGER REFERENCES zone_master(zone_id) ON DELETE SET NULL,

        detected_at          TIMESTAMPTZ DEFAULT NOW(),
        last_seen_at         TIMESTAMPTZ DEFAULT NOW(),
        detection_count      INTEGER DEFAULT 1,
        is_open              BOOLEAN DEFAULT TRUE,
        closed_at            TIMESTAMPTZ,

        external_object_id   TEXT DEFAULT '',
        external_event_id    TEXT DEFAULT '',

        snapshot_url         TEXT,
        video_clip_url       TEXT,
        confidence_score     NUMERIC(6,4),
        max_confidence_score NUMERIC(6,4),
        detection_metadata   JSONB,

        status               TEXT DEFAULT 'new'
                             CHECK (status IN ('new','acknowledged','in_progress','resolved','false_positive')),
        acknowledged_by      INTEGER REFERENCES users_master(user_id) ON DELETE SET NULL,
        acknowledged_at      TIMESTAMPTZ,
        resolution_note      TEXT,

        notified_at          TIMESTAMPTZ,
        notification_rounds  INTEGER DEFAULT 0,
        created_at           TIMESTAMPTZ DEFAULT NOW()
    );
    """,

    # The two access patterns the platform actually uses, plus the dedup lookup.
    # alert_log takes the most writes in the system, so these matter.
    "CREATE INDEX IF NOT EXISTS idx_alert_camera_time ON alert_log (camera_id, detected_at DESC);",
    "CREATE INDEX IF NOT EXISTS idx_alert_plant_time  ON alert_log (plant_id, detected_at DESC);",
    "CREATE INDEX IF NOT EXISTS idx_alert_status_time ON alert_log (status, detected_at DESC);",
    """
    CREATE INDEX IF NOT EXISTS idx_alert_dedup
        ON alert_log (camera_id, alert_type_id, is_open, last_seen_at DESC);
    """,
    # Makes a retried ingest call safe: the same external_event_id can never
    # create two incidents.
    """
    CREATE UNIQUE INDEX IF NOT EXISTS uniq_alert_external_event_id
        ON alert_log (external_event_id) WHERE external_event_id <> '';
    """,

    # ---------- Notification audit ----------
    # Without this there is no way to answer "did the email actually go out?"
    # or to retry a failed send.
    """
    CREATE TABLE IF NOT EXISTS notification_log (
        notification_id BIGSERIAL PRIMARY KEY,
        alert_id        BIGINT NOT NULL REFERENCES alert_log(alert_id) ON DELETE CASCADE,
        sent_to_user_id INTEGER REFERENCES users_master(user_id) ON DELETE SET NULL,
        recipient_email TEXT,
        channel         TEXT DEFAULT 'email',
        status          TEXT DEFAULT 'pending'
                        CHECK (status IN ('pending','sent','failed')),
        retry_count     INTEGER DEFAULT 0,
        error_message   TEXT,
        subject         TEXT,
        reason          TEXT,
        is_digest       BOOLEAN DEFAULT FALSE,
        created_at      TIMESTAMPTZ DEFAULT NOW(),
        sent_at         TIMESTAMPTZ
    );
    """,

    "CREATE INDEX IF NOT EXISTS idx_notif_alert_user ON notification_log (alert_id, sent_to_user_id);",
    "CREATE INDEX IF NOT EXISTS idx_notif_status_time ON notification_log (status, created_at DESC);",

    # The daily Excel breach report is not tied to a single alert, so its
    # notification_log row carries a NULL alert_id. Dropping NOT NULL is a no-op
    # when it has already been dropped, so this stays idempotent.
    "ALTER TABLE notification_log ALTER COLUMN alert_id DROP NOT NULL;",

    # Per-user policy. This is what makes the Super Admin routing decision
    # configurable rather than hardcoded: real-time email above a severity
    # threshold, and an optional digest for everything quieter.
    """
    CREATE TABLE IF NOT EXISTS notification_preference (
        preference_id         SERIAL PRIMARY KEY,
        user_id               INTEGER UNIQUE NOT NULL REFERENCES users_master(user_id) ON DELETE CASCADE,
        email_enabled         BOOLEAN DEFAULT TRUE,
        realtime_min_severity TEXT DEFAULT 'low'
                              CHECK (realtime_min_severity IN ('critical','high','medium','low')),
        digest_enabled        BOOLEAN DEFAULT FALSE,
        digest_interval_hours INTEGER DEFAULT 24,
        digest_min_severity   TEXT DEFAULT 'low'
                              CHECK (digest_min_severity IN ('critical','high','medium','low')),
        last_digest_sent_at   TIMESTAMPTZ
    );
    """,

    # ---------- Machine clients (alert ingestion) ----------
    # The detection service authenticates with an API key. Only a salted hash is
    # stored, so a database dump does not hand over working credentials.
    """
    CREATE TABLE IF NOT EXISTS service_client (
        client_id     SERIAL PRIMARY KEY,
        name          TEXT UNIQUE NOT NULL,
        key_prefix    TEXT NOT NULL,
        key_hash      TEXT NOT NULL,
        plant_id      INTEGER REFERENCES plant_master(plant_id) ON DELETE CASCADE,
        allowed_ips   TEXT DEFAULT '',
        is_active     BOOLEAN DEFAULT TRUE,
        created_at    TIMESTAMPTZ DEFAULT NOW(),
        last_used_at  TIMESTAMPTZ,
        request_count BIGINT DEFAULT 0
    );
    """,

    "CREATE INDEX IF NOT EXISTS idx_service_client_prefix ON service_client (key_prefix) WHERE is_active;",

    # ---------- Sessions ----------
    # Browser sessions live in the database rather than in memory, so they
    # survive a restart and can be revoked. Only a hash of the token is stored:
    # the cookie value itself is never recoverable from the database.
    """
    CREATE TABLE IF NOT EXISTS user_session (
        session_id   BIGSERIAL PRIMARY KEY,
        token_hash   TEXT UNIQUE NOT NULL,
        user_id      INTEGER NOT NULL REFERENCES users_master(user_id) ON DELETE CASCADE,
        created_at   TIMESTAMPTZ DEFAULT NOW(),
        expires_at   TIMESTAMPTZ NOT NULL,
        last_seen_at TIMESTAMPTZ DEFAULT NOW(),
        ip_address   TEXT
    );
    """,

    "CREATE INDEX IF NOT EXISTS idx_session_user ON user_session (user_id);",

    # ---------- Audit trail ----------
    # user_id is ON DELETE SET NULL and user_label keeps the name as text, so
    # removing a person never erases the record of what they did.
    """
    CREATE TABLE IF NOT EXISTS plant_logs (
        log_id     BIGSERIAL PRIMARY KEY,
        plant_id   INTEGER REFERENCES plant_master(plant_id) ON DELETE CASCADE,
        user_id    INTEGER REFERENCES users_master(user_id) ON DELETE SET NULL,
        user_label TEXT,
        action     TEXT NOT NULL,
        module     TEXT,
        details    JSONB,
        ip_address TEXT,
        user_agent TEXT,
        timestamp  TIMESTAMPTZ DEFAULT NOW()
    );
    """,

    "CREATE INDEX IF NOT EXISTS idx_plantlog_plant_time ON plant_logs (plant_id, timestamp DESC);",
    "CREATE INDEX IF NOT EXISTS idx_plantlog_user_time  ON plant_logs (user_id, timestamp DESC);",
    "CREATE INDEX IF NOT EXISTS idx_plantlog_action     ON plant_logs (action);",

    # ---------- Recording configuration ----------------------------------
    # One row per camera. is_recording is the master on/off toggle the UI
    # controls. retention_days drives auto-deletion by recorder.py.
    # segment_minutes is the MP4 chunk size (default 60 = 1 file per hour).
    # Stored here so recorder.py only needs to call /api/recordings/worker-config
    # to know what to do — it never reads .env directly.
    """
    CREATE TABLE IF NOT EXISTS recording_config (
        config_id         SERIAL PRIMARY KEY,
        camera_id         INTEGER NOT NULL UNIQUE
                          REFERENCES camera_master(camera_id) ON DELETE CASCADE,
        is_recording      BOOLEAN DEFAULT FALSE,
        retention_days    INTEGER DEFAULT 30,
        segment_minutes   INTEGER DEFAULT 60,
        storage_path      TEXT,
        enabled_by        INTEGER REFERENCES users_master(user_id) ON DELETE SET NULL,
        enabled_at        TIMESTAMPTZ,
        updated_at        TIMESTAMPTZ DEFAULT NOW()
    );
    """,

    "CREATE INDEX IF NOT EXISTS idx_recording_cfg_active ON recording_config (is_recording) WHERE is_recording;",

    # ---------- Direct-connect camera devices ----------------------------
    # Tracks cameras plugged directly into the CPU via switch+cable (the
    # non-NVR path). One row per physical device discovered on the subnet.
    # When the user assigns an IP and adds the device as a camera it gets a
    # camera_id FK; until then camera_id is NULL.
    # connection_type distinguishes PoE from non-PoE (non-PoE cameras have
    # their own power supply). switch_port is the physical port number on the
    # 8-port CP Plus switch (1-8).
    """
    CREATE TABLE IF NOT EXISTS direct_camera (
        device_id         SERIAL PRIMARY KEY,
        mac_address       TEXT UNIQUE NOT NULL,
        discovered_ip     TEXT,
        assigned_ip       TEXT,
        camera_id         INTEGER REFERENCES camera_master(camera_id) ON DELETE SET NULL,
        switch_port       INTEGER,
        connection_type   TEXT DEFAULT 'poe'
                          CHECK (connection_type IN ('poe','non_poe','unknown')),
        onvif_supported   BOOLEAN,
        vendor            TEXT,
        model_name        TEXT,
        firmware_version  TEXT,
        onvif_username    TEXT,
        onvif_password    TEXT,
        detected_rtsp_url TEXT,          -- RTSP URL fetched automatically via ONVIF GetStreamUri
        status            TEXT DEFAULT 'discovered'
                          CHECK (status IN ('discovered','assigned','online','offline')),
        last_seen_at      TIMESTAMPTZ DEFAULT NOW(),
        discovered_at     TIMESTAMPTZ DEFAULT NOW(),
        notes             TEXT
    );
    """,

    "CREATE INDEX IF NOT EXISTS idx_direct_cam_status ON direct_camera (status);",
    "CREATE INDEX IF NOT EXISTS idx_direct_cam_camera ON direct_camera (camera_id) WHERE camera_id IS NOT NULL;",
    # Additive migrations — safe to run on existing databases (IF NOT EXISTS / IF column doesn't exist)
    "ALTER TABLE direct_camera ADD COLUMN IF NOT EXISTS detected_rtsp_url TEXT;",
    # Replace the table-level UNIQUE(plant_id, camera_name) with a partial unique
    # index that only enforces uniqueness among non-deleted (active) cameras.
    # This allows re-registering a camera under the same name after it is deleted.
    # The DROP is a no-op if the constraint was already converted.
    """DO $$
    BEGIN
        IF EXISTS (
            SELECT 1 FROM pg_constraint
            WHERE conname = 'camera_master_plant_id_camera_name_key'
              AND conrelid = 'camera_master'::regclass
        ) THEN
            ALTER TABLE camera_master
                DROP CONSTRAINT camera_master_plant_id_camera_name_key;
        END IF;
    END $$;""",
    """CREATE UNIQUE INDEX IF NOT EXISTS uq_camera_name_active
       ON camera_master (plant_id, camera_name)
       WHERE deleted_at IS NULL;""",
]


# ---------- Seed data ----------
# role -> module -> (view, edit, delete, acknowledge, export)
#
# These are the DEFAULT feature templates for each role, not a hardcoded rule.
# When a user is created (or their role changed) these values are copied into
# user_permission as that person's starting features; every access check then
# reads the per-user set, so an admin can tune one individual without touching
# anyone else who shares the role.
#
# Plant Head and Plant IT get the same broad, plant-scoped access. The one
# difference between them - Plant IT may not create, edit or delete a Plant Head
# account - is a rule in the user endpoints, not a flag here. Genuinely global
# actions (creating a whole new plant, editing the shared alert-type catalog or
# camera-brand list) stay Super Admin only regardless of these flags.
PERMISSION_MATRIX = {
    "superadmin": {
        # Full access to everything.
        "cameras": (True, True, True, True, True),
        "alerts":  (True, True, True, True, True),
        "users":   (True, True, True, True, True),
        "plants":  (True, True, True, True, True),
        "reports": (True, True, True, True, True),
        "plate_colors": (True, True, True, False, False),
    },
    "admin": {
        # Same full, all-plant access as Super Admin. The one difference is
        # account management: an Admin may not create, edit or delete a Super
        # Admin or another Admin. That rule lives in _assert_can_manage_target,
        # not here, because this matrix only seeds the module feature flags.
        "cameras": (True, True, True, True, True),
        "alerts":  (True, True, True, True, True),
        "users":   (True, True, True, True, True),
        "plants":  (True, True, True, True, True),
        "reports": (True, True, True, True, True),
        "plate_colors": (True, True, True, False, False),
    },
    "planthead": {
        # Full control of their own plant: cameras, alerts, users and the
        # plant/zone records. Cannot delete the plant itself (a global act) and
        # by default does not edit the shared alert-type catalog.
        "cameras": (True, True, True, False, True),
        "alerts":  (True, False, False, True,  True),
        "users":   (True, True, True, False, False),
        "plants":  (True, True, False, False, True),
        "reports": (True, False, False, False, True),
        "plate_colors": (True, True, True, False, False),
    },
    "plantit": {
        # Same defaults as Plant Head. The Plant-Head-account restriction is
        # enforced separately in the user endpoints.
        "cameras": (True, True, True, False, True),
        "alerts":  (True, False, False, True,  True),
        "users":   (True, True, True, False, False),
        "plants":  (True, True, False, False, True),
        "reports": (True, False, False, False, True),
        "plate_colors": (True, True, True, False, False),
    },
    "security": {
        # View-only: their assigned cameras and the alerts on those cameras.
        # No acknowledge, no edits, no user or plant visibility.
        "cameras": (True, False, False, False, False),
        "alerts":  (True, False, False, False, False),
        "users":   (False, False, False, False, False),
        "plants":  (False, False, False, False, False),
        "reports": (False, False, False, False, False),
        "plate_colors": (True, False, False, False, False),
    },
}

ROLE_DESCRIPTIONS = {
    "superadmin": "Full access - all plants, cameras, users and configuration",
    "admin":      "Full access like Super Admin, but cannot manage Super Admin or Admin accounts",
    "planthead":  "Full control of their own plant - cameras, alerts and users",
    "plantit":    "Full control of their own plant, except Plant Head accounts",
    "security":   "View-only: their assigned cameras and those cameras' alerts",
}

# The three timing columns are what make alerting behave sensibly:
#   dedup_window   - repeat detections inside this window fold into the open
#                    incident. Must simply exceed the detection service's
#                    reporting interval.
#   auto_close     - how long after detections STOP before the occurrence counts
#                    as over. A truck that drives away and returns later raises a
#                    new alert; one that never moved stays a single alert.
#   renotify_after - reminder cadence while the incident is still open. Only set
#                    for fire and smoke, where silence about an ongoing
#                    emergency is the bigger risk.
DEFAULT_ALERT_TYPES = [
    ("NO_PPE", "No PPE kit detected", "high",
     "A person was detected without the required protective equipment.", 300, 300, None),
    ("FIRE", "Fire detection", "critical",
     "Flames detected in the camera's field of view.", 120, 300, 900),
    ("SMOKE", "Smoke detection", "critical",
     "Smoke detected in the camera's field of view.", 120, 300, 900),
    ("ILLEGAL_PARK", "Illegal parking", "medium",
     "A vehicle is parked in a no-parking or restricted area.", 600, 900, None),
    ("REST_AREA", "Restricted area intrusion", "high",
     "A person entered a zone marked as restricted.", 180, 300, None),
    ("WEAPON", "Weapon detected", "critical",
     "A weapon (firearm, knife or similar) was detected in view.", 120, 300, 600),
    ("CROWD", "Crowd gathering", "medium",
     "More people than the configured limit were seen standing together.", 120, 180, None),
    ("THEFT", "Theft / object moved", "high",
     "A guarded object was moved or removed from its marked area.", 120, 300, None),
    ("ABNORMAL_ACTIVITY", "Abnormal activity", "high",
     "Abnormal human activity (such as fighting, a fall, or running) was "
     "detected in the camera's field of view.", 120, 300, None),
    # Camera tampering. Always on for every camera (no per-camera toggle). The
    # dedup window is a full day (86400s) so the first tamper detection for a
    # camera raises ONE immediate alert and every further detection that day is
    # folded into it -- "one immediate alert per camera per day". A daily
    # summary job emails the full list of tampered cameras once a day.
    ("CAMERA_TAMPER", "Camera tampering", "high",
     "A camera appears blocked, defocused, or moved -- its view can no longer "
     "be trusted for surveillance.", 86400, 86400, None),
    ("VEHICLE_COLLISION", "Vehicle collision", "critical",
     "A vehicle crash or collision was detected in the camera's field of view.",
     120, 300, None),
    # Plate colour (display-only: recorded + shown in the alert feed and on the
    # external scrolling display via /api/display/ticker, but never emailed).
    # Short dedup so a vehicle scrolling past raises one event, then again after
    # the window; auto-close ends the occurrence once it leaves view.
    ("PLATE_COLOR", "Vehicle plate color", "medium",
     "A vehicle number plate was detected and categorised by colour for the "
     "display board.", 20, 60, None),
]

# ----------------------------------------------------------
# DETECTION FEATURE CATALOG
# ----------------------------------------------------------
# The seven AI features the standalone detection worker (detector.py) can run
# per camera. Each is toggled on/off per camera and optionally scoped to a
# drawn region of interest (ROI). This catalog is the single source of truth
# shared by the config endpoints, the worker and the frontend, so adding the
# future features (up to ~15) is a matter of extending this list plus teaching
# detector.py how to run that one model.
#
#   code            - stable identifier stored on camera_feature_config
#   name            - label shown in the UI
#   alert_type_code - which alert_type_master row a detection of this feature
#                     raises (must exist in DEFAULT_ALERT_TYPES above)
#   model           - which model the worker loads for it. Several features
#                     share the general COCO model, which is the main GPU saving.
#   needs_roi       - whether a coverage area is meaningful for it
#   roi_shape       - "polygon" for an area, "box" for the theft guard box
#   params          - default tunables, editable per camera from the UI
DETECTION_FEATURES = [
    {"code": "no_ppe", "name": "No PPE kit", "alert_type_code": "NO_PPE",
     "model": "ppe", "needs_roi": True, "roi_shape": "polygon",
     "params": {"min_confidence": 0.45}},
    # Fire and smoke are two separate features/alerts even though they share the
    # one fire model (so there is no extra GPU cost): the worker routes the
    # model's fire/flame classes to FIRE and its smoke classes to SMOKE.
    {"code": "fire", "name": "Fire", "alert_type_code": "FIRE",
     "model": "fire", "needs_roi": True, "roi_shape": "polygon",
     "params": {"min_confidence": 0.40}},
    {"code": "smoke", "name": "Smoke", "alert_type_code": "SMOKE",
     "model": "fire", "needs_roi": True, "roi_shape": "polygon",
     "params": {"min_confidence": 0.40}},
    {"code": "illegal_parking", "name": "Illegal parking", "alert_type_code": "ILLEGAL_PARK",
     "model": "coco", "needs_roi": True, "roi_shape": "polygon",
     "params": {"min_confidence": 0.40}},
    {"code": "restricted_area", "name": "Restricted area intrusion", "alert_type_code": "REST_AREA",
     "model": "coco", "needs_roi": True, "roi_shape": "polygon",
     "params": {"min_confidence": 0.40}},
    {"code": "crowd", "name": "Crowd gathering", "alert_type_code": "CROWD",
     "model": "coco", "needs_roi": True, "roi_shape": "polygon",
     "params": {"min_confidence": 0.40, "people_threshold": 4}},
    {"code": "weapon", "name": "Weapon detection", "alert_type_code": "WEAPON",
     "model": "weapon", "needs_roi": True, "roi_shape": "polygon",
     "params": {"min_confidence": 0.45}},
    {"code": "theft", "name": "Theft (guarded object)", "alert_type_code": "THEFT",
     "model": "motion", "needs_roi": True, "roi_shape": "box",
     "params": {"sensitivity": 0.25, "trigger_frames": 5}},
    # Abnormal activity (action recognition). Pose-based: a YOLO pose model
    # supplies per-person skeletons, and a sliding-window keypoint-motion
    # classifier labels fighting / falling / running. The worker also crops the
    # clearest face of each person involved and stores it with the alert, so an
    # employee face database can name them later. One alert per activity; a
    # fresh alert only when the activity's headcount exceeds its previous max.
    #   min_confidence   - floor on the pose model's person confidence
    #   window_seconds   - how much recent motion the classifier looks at
    #   action_threshold - confidence floor on the action classification
    {"code": "abnormal_activity", "name": "Abnormal activity", "alert_type_code": "ABNORMAL_ACTIVITY",
     "model": "pose", "needs_roi": True, "roi_shape": "polygon",
     "params": {"min_confidence": 0.40, "window_seconds": 1.5, "action_threshold": 0.50}},
    # Vehicle collision. A HYBRID detector: a trained accident model
    # (accident.pt, classes accident/vehicle) gives a visual crash score, and a
    # motion heuristic on the shared COCO vehicle tracks (two vehicles
    # converging, overlapping, then an abrupt velocity change) gives a
    # behavioural score. The two are fused by OR/max, matching the best
    # open-source accident pipelines. Covers cars, motorcycles, buses, trucks.
    # Whole-frame by default; an ROI narrows it to a junction/road area. One
    # alert per accident.
    #   min_confidence    - person/vehicle (COCO) confidence floor
    #   accident_confidence - visual accident-model score needed to count
    #   heuristic_threshold - behavioural crash score (0..1) needed to count
    {"code": "vehicle_collision", "name": "Vehicle collision", "alert_type_code": "VEHICLE_COLLISION",
     "model": "accident", "needs_roi": True, "roi_shape": "polygon",
     "params": {"min_confidence": 0.40, "accident_confidence": 0.45,
                "heuristic_threshold": 0.60}},
    # Vehicle number-plate colour. Reuses the general COCO model to find
    # vehicles (no extra weights): the worker then localises the plate
    # classically and classifies its background colour. A per-camera
    # save_snapshots toggle controls whether a plate crop is stored with the
    # alert. Raises a display-only PLATE_COLOR event (no email) carrying the
    # colour's configured direction text.
    {"code": "plate_color", "name": "Plate color", "alert_type_code": "PLATE_COLOR",
     "model": "coco", "needs_roi": True, "roi_shape": "polygon",
     "params": {"min_confidence": 0.40, "save_snapshots": False}},
]

DETECTION_FEATURE_CODES = {f["code"] for f in DETECTION_FEATURES}

# Alert types that raise a display event but never trigger email. The plate
# colour feature feeds an external scrolling display, so its alerts are still
# recorded (and shown in the platform alert feed) but deliberately NOT emailed.
DISPLAY_ONLY_ALERT_TYPES = {"PLATE_COLOR"}

DEFAULT_PLANTS = [
    ("PP1", "Production Plant 1", "manufacturing"),
    ("PP2", "Production Plant 2", "manufacturing"),
    ("CORP", "Corporate Office", "corporate"),
]

# stream_url_pattern is the template Plant IT uses when adding a camera of that
# make. Placeholders: {user} {password} {host} {port} {channel}
DEFAULT_BRANDS = [
    ("Hikvision", "ONVIF",
     "rtsp://{user}:{password}@{host}:{port}/Streaming/Channels/{channel}", 554, "digest"),
    ("CP Plus", "ONVIF",
     "rtsp://{user}:{password}@{host}:{port}/cam/realmonitor?channel={channel}&subtype=0", 554, "digest"),
    ("Dahua", "ONVIF",
     "rtsp://{user}:{password}@{host}:{port}/cam/realmonitor?channel={channel}&subtype=0", 554, "digest"),
]

# Vehicle number-plate colour master. Each colour carries a direction message
# the display board scrolls when that plate colour is detected. Editable from
# the Master data -> Plate colors tab. (color_code, color_name, direction_text,
# hex_color)
DEFAULT_PLATE_COLORS = [
    ("white",  "White plate (private)",         "Private vehicle - allow entry.",                       "#f8fafc"),
    ("yellow", "Yellow plate (commercial)",     "Commercial vehicle - verify permit and log trip.",     "#facc15"),
    ("green",  "Green plate (electric)",        "Electric vehicle - direct to EV parking bay.",          "#22c55e"),
    ("red",    "Red plate (temporary)",         "Temporary registration - stop and verify documents.",   "#ef4444"),
]


def init_db():
    """Create every table, index and seed row. Safe to run on every startup."""
    conn = get_db_connection()
    cur = conn.cursor()
    try:
        for statement in SCHEMA_STATEMENTS:
            cur.execute(statement)
        conn.commit()

        # plant_master.plant_head_user_id -> users_master is added only now,
        # because the two tables reference each other and one direction has to
        # wait until both exist. Guarded so re-running is harmless.
        cur.execute(
            """
            SELECT 1 FROM pg_constraint WHERE conname = 'fk_plant_head_user'
            """
        )
        if not cur.fetchone():
            cur.execute(
                """
                ALTER TABLE plant_master
                    ADD CONSTRAINT fk_plant_head_user
                    FOREIGN KEY (plant_head_user_id)
                    REFERENCES users_master(user_id) ON DELETE SET NULL
                """
            )
            conn.commit()

        # camera_master.deleted_at enables SOFT deletion of cameras. A camera is
        # never hard-deleted, because alert_log references it with ON DELETE
        # CASCADE -- dropping the row would destroy the very alert history this
        # platform exists to keep. Instead a deleted camera is stamped with a
        # timestamp and hidden from every active view, while its alerts stay
        # intact. Guarded + IF NOT EXISTS so re-running on an existing database
        # is harmless.
        cur.execute(
            "ALTER TABLE camera_master ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ"
        )
        cur.execute(
            "CREATE INDEX IF NOT EXISTS idx_camera_not_deleted "
            "ON camera_master (plant_id) WHERE deleted_at IS NULL"
        )
        conn.commit()

        # ---- Zone removal migration (idempotent) ----
        # Zones were removed from the product. Drop the foreign-key columns from
        # the tables that referenced zone_master, then drop the table itself.
        # Each step is guarded so re-running on a database that is already clean
        # is a no-op.
        cur.execute(
            """SELECT 1 FROM information_schema.columns
                WHERE table_name = 'camera_master' AND column_name = 'zone_id'"""
        )
        if cur.fetchone():
            cur.execute(
                "ALTER TABLE camera_master DROP COLUMN IF EXISTS zone_id"
            )

        cur.execute(
            """SELECT 1 FROM information_schema.columns
                WHERE table_name = 'alert_log' AND column_name = 'zone_id'"""
        )
        if cur.fetchone():
            cur.execute(
                "ALTER TABLE alert_log DROP COLUMN IF EXISTS zone_id"
            )

        cur.execute(
            "SELECT 1 FROM information_schema.tables WHERE table_name = 'zone_master'"
        )
        if cur.fetchone():
            cur.execute("DROP TABLE IF EXISTS zone_master CASCADE")

        conn.commit()

        # ---- Seed roles and the permission matrix ----
        for role_name, modules in PERMISSION_MATRIX.items():
            cur.execute(
                """INSERT INTO role_master (role_name, description)
                   VALUES (%s, %s) ON CONFLICT (role_name) DO NOTHING""",
                (role_name, ROLE_DESCRIPTIONS[role_name]),
            )
            cur.execute("SELECT role_id FROM role_master WHERE role_name = %s", (role_name,))
            role_id = cur.fetchone()[0]

            for module_name, flags in modules.items():
                view, edit, delete, ack, export = flags
                # DO UPDATE: role_permission is now a template that seeds each
                # user's editable per-user permissions. Keeping the templates in
                # step with the code defaults on startup is what lets us ship a
                # revised default matrix to an existing database. Individual
                # tuning lives in user_permission, so it is not disturbed by this.
                cur.execute(
                    """INSERT INTO role_permission
                         (role_id, module_name, can_view, can_edit, can_delete,
                          can_acknowledge_alert, can_export)
                       VALUES (%s,%s,%s,%s,%s,%s,%s)
                       ON CONFLICT (role_id, module_name) DO UPDATE SET
                         can_view = EXCLUDED.can_view,
                         can_edit = EXCLUDED.can_edit,
                         can_delete = EXCLUDED.can_delete,
                         can_acknowledge_alert = EXCLUDED.can_acknowledge_alert,
                         can_export = EXCLUDED.can_export""",
                    (role_id, module_name, view, edit, delete, ack, export),
                )

        # ---- Seed the alert type catalog ----
        for code, name, severity, description, dedup, close, renotify in DEFAULT_ALERT_TYPES:
            cur.execute(
                """INSERT INTO alert_type_master
                     (code, alert_type_name, severity_level, description,
                      dedup_window_seconds, auto_close_seconds, renotify_after_seconds)
                   VALUES (%s,%s,%s,%s,%s,%s,%s)
                   ON CONFLICT (code) DO NOTHING""",
                (code, name, severity, description, dedup, close, renotify),
            )

        # ---- Seed plants (more are added at runtime from the UI) ----
        for code, name, plant_type in DEFAULT_PLANTS:
            cur.execute(
                """INSERT INTO plant_master (plant_code, plant_name, plant_type)
                   VALUES (%s,%s,%s) ON CONFLICT (plant_code) DO NOTHING""",
                (code, name, plant_type),
            )

        # ---- Seed camera brands ----
        for name, protocol, pattern, port, auth in DEFAULT_BRANDS:
            cur.execute(
                """INSERT INTO camera_brand_master
                     (brand_name, protocol_type, stream_url_pattern, default_port, auth_type)
                   VALUES (%s,%s,%s,%s,%s) ON CONFLICT (brand_name) DO NOTHING""",
                (name, protocol, pattern, port, auth),
            )

        # ---- Seed the plate colour master ----
        for code, name, direction, hexc in DEFAULT_PLATE_COLORS:
            cur.execute(
                """INSERT INTO plate_color_master
                     (color_code, color_name, direction_text, hex_color, is_active)
                   VALUES (%s,%s,%s,%s,TRUE)
                   ON CONFLICT (color_code) DO NOTHING""",
                (code, name, direction, hexc),
            )

        # Backfill the new plate_colors permission module for every existing
        # user from their role template. Idempotent: only inserts where the row
        # is missing, so deliberate per-user tuning is never overwritten. This
        # runs after the role_permission templates (seeded above) so the
        # plate_colors template row already exists for each role.
        cur.execute(
            """
            INSERT INTO user_permission
              (user_id, module_name, can_view, can_edit, can_delete,
               can_acknowledge_alert, can_export)
            SELECT u.user_id, 'plate_colors',
                   rp.can_view, rp.can_edit, rp.can_delete,
                   rp.can_acknowledge_alert, rp.can_export
              FROM users_master u
              JOIN role_master r ON r.role_id = u.role_id
              JOIN role_permission rp ON rp.role_id = r.role_id
                             AND rp.module_name = 'plate_colors'
             WHERE NOT EXISTS (
                 SELECT 1 FROM user_permission up
                  WHERE up.user_id = u.user_id AND up.module_name = 'plate_colors'
             )
            """
        )

        # ---- Add connection_type to camera_master (idempotent) ----
        # Distinguishes NVR/RTSP cameras from directly-connected cameras.
        # 'rtsp' = added manually or via NVR with an RTSP URL.
        # 'direct' = plugged into the CPU via switch, discovered by the
        #            camera-config scanner.
        cur.execute(
            """SELECT 1 FROM information_schema.columns
                WHERE table_name = 'camera_master'
                  AND column_name = 'connection_type'"""
        )
        if not cur.fetchone():
            cur.execute(
                "ALTER TABLE camera_master ADD COLUMN connection_type TEXT DEFAULT 'rtsp' "
                "CHECK (connection_type IN ('rtsp','direct'))"
            )
            conn.commit()

        # ---- Backfill connection_type for existing cameras ----
        cur.execute(
            "UPDATE camera_master SET connection_type = 'rtsp' WHERE connection_type IS NULL"
        )
        conn.commit()

        # ---- Ensure recording_config and direct_camera exist ----
        # Already created by SCHEMA_STATEMENTS above on first run; these
        # ALTER TABLE guards are for databases that were created before the
        # new tables were added.
        cur.execute(
            "ALTER TABLE recording_config ADD COLUMN IF NOT EXISTS storage_path TEXT"
        )
        conn.commit()

        conn.commit()
        logger.info("Schema and seed data are up to date")
    finally:
        cur.close()
        conn.close()

    ensure_bootstrap_admin()
    ensure_ingest_client()
    backfill_user_permissions()


def backfill_user_permissions():
    """Give every user a per-user permission set if they do not have one yet.

    Runs on each startup so a fresh install, and an existing database being
    upgraded to the per-user model, both end up with user_permission populated
    from each person's role template. Users who already have rows are left
    untouched, so deliberate per-user tuning is never overwritten.
    """
    with db_cursor(commit=True) as cur:
        cur.execute(
            """SELECT u.user_id, u.role_id
                 FROM users_master u
                 LEFT JOIN user_permission up ON up.user_id = u.user_id
                WHERE u.role_id IS NOT NULL AND up.user_id IS NULL
                GROUP BY u.user_id, u.role_id"""
        )
        pending = cur.fetchall()
        for row in pending:
            seed_user_permissions(cur, row["user_id"], row["role_id"])
        if pending:
            logger.info("Seeded per-user permissions for %d user(s)", len(pending))


def ensure_bootstrap_admin():
    """Guarantee at least one Super Admin exists, so the system is never locked.

    On a brand-new database this creates the account from the BOOTSTRAP_ADMIN_*
    settings in .env.
    """
    with db_cursor(commit=True) as cur:
        cur.execute(
            """SELECT u.user_id FROM users_master u
                 JOIN role_master r ON r.role_id = u.role_id
                WHERE r.role_name = 'superadmin' AND u.is_active"""
        )
        if cur.fetchone():
            return

        if not BOOTSTRAP_ADMIN_PASSWORD:
            logger.warning(
                "No Super Admin exists and BOOTSTRAP_ADMIN_PASSWORD is not set in "
                ".env, so none was created. Set it and restart."
            )
            return

        cur.execute("SELECT role_id FROM role_master WHERE role_name = 'superadmin'")
        row = cur.fetchone()
        if not row:
            return
        role_id = row["role_id"]

        cur.execute(
            """INSERT INTO users_master
                 (bnest_employee_id, full_name, email, role_id, password_hash, is_active)
               VALUES (%s,%s,%s,%s,%s,TRUE)
               ON CONFLICT (bnest_employee_id) DO UPDATE
                   SET role_id = EXCLUDED.role_id, is_active = TRUE
               RETURNING user_id""",
            (
                BOOTSTRAP_ADMIN_ID,
                BOOTSTRAP_ADMIN_NAME,
                BOOTSTRAP_ADMIN_EMAIL,
                role_id,
                hash_password(BOOTSTRAP_ADMIN_PASSWORD),
            ),
        )
        user_id = cur.fetchone()["user_id"]
        cur.execute(
            """INSERT INTO notification_preference (user_id) VALUES (%s)
               ON CONFLICT (user_id) DO NOTHING""",
            (user_id,),
        )
        logger.warning(
            "Created the first Super Admin %r. Change this password after signing "
            "in, and set AUTH_ADAPTER=bnest once the SSO details are in place.",
            BOOTSTRAP_ADMIN_ID,
        )


def ensure_ingest_client():
    """Register the API key the external AI detection service will use.

    The ingestion endpoint is never left open: without a key, anyone able to
    reach this host could inject fake alerts and trigger a mass-email storm to
    plant heads. If INGEST_API_KEY is not set in .env, a key is generated and
    printed once -- it is stored only as a hash and cannot be recovered later.
    """
    with db_cursor(commit=True) as cur:
        cur.execute("SELECT 1 FROM service_client WHERE name = %s", (INGEST_CLIENT_NAME,))
        if cur.fetchone():
            return

        raw_key = INGEST_API_KEY or generate_api_key()
        cur.execute(
            """INSERT INTO service_client (name, key_prefix, key_hash)
               VALUES (%s,%s,%s) ON CONFLICT (name) DO NOTHING""",
            (INGEST_CLIENT_NAME, raw_key[:8], hash_password(raw_key)),
        )

        if not INGEST_API_KEY:
            print("\n" + "=" * 70)
            print("  INGESTION API KEY for the AI detection service")
            print("  Send it as the X-API-Key header on POST /api/alerts/ingest.")
            print("  Stored only as a hash, so this is the one time it is shown:")
            print(f"\n      {raw_key}\n")
            print("  Add it to .env as INGEST_API_KEY to keep it stable.")
            print("=" * 70 + "\n")


# ==========================================================
# PASSWORD HASHING
# ----------------------------------------------------------
# PBKDF2-HMAC-SHA256 with a per-password random salt, from the standard library
# (no extra dependency). A plain unsalted SHA-256 would be fast enough to brute
# force a leaked hash on commodity hardware, and identical passwords would
# produce identical hashes; the salt and the iteration count remove both
# problems. Stored format: pbkdf2_sha256$<iterations>$<salt_hex>$<hash_hex>
# ==========================================================

PBKDF2_ITERATIONS = _env_int("PBKDF2_ITERATIONS", 260000)


def hash_password(password: str) -> str:
    """Hash a password (or an API key) for storage."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    """Check a password against a stored hash, in constant time."""
    if not password or not stored:
        return False
    try:
        algorithm, iterations, salt_hex, hash_hex = stored.split("$", 3)
    except ValueError:
        return False
    if algorithm != "pbkdf2_sha256":
        return False
    try:
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations)
        )
    except (ValueError, TypeError):
        return False
    # compare_digest, not ==, so the comparison cannot be timed to leak the hash.
    return hmac.compare_digest(digest.hex(), hash_hex)


def generate_api_key() -> str:
    """Create a new random API key. Shown once, never recoverable afterwards."""
    return f"bal_{secrets.token_urlsafe(32)}"


def hash_session_token(token: str) -> str:
    """Hash a session token for storage.

    A plain SHA-256 is right here, unlike for passwords: the token is 32 bytes of
    cryptographic randomness, so there is no low-entropy secret to brute force,
    and session lookup happens on every request and must stay cheap.
    """
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# ==========================================================
# REQUEST HELPERS
# ==========================================================

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def sanitize_email(email: str) -> Optional[str]:
    """Trim + validate an email address; returns None when unusable.
    Also rejects CR/LF, which would allow email header injection."""
    if not email:
        return None
    email = email.strip()
    if "\n" in email or "\r" in email:
        return None
    if not EMAIL_RE.match(email):
        return None
    return email


def client_ip(request: Request) -> str:
    """Best-effort source address, honouring a reverse proxy if one is present."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def json_safe(value):
    """Make DB rows JSON-serialisable (dates, Decimals, RealDictRow)."""
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, dict):
        return {k: json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_safe(v) for v in value]
    return value


def rows_to_json(rows) -> List[dict]:
    return [json_safe(dict(row)) for row in rows]


# ==========================================================
# AUDIT TRAIL (plant_logs)
# ==========================================================

def record_action(
    user: Optional[dict],
    action: str,
    module: str = "",
    plant_id: Optional[int] = None,
    details=None,
    request: Optional[Request] = None,
):
    """Write one row to plant_logs.

    Audit writing must never break the operation it is recording, so a failure
    here is logged and swallowed. Losing an audit line is bad; failing a camera
    update because the audit insert hiccupped would be worse.
    """
    try:
        with db_cursor(commit=True) as cur:
            cur.execute(
                """INSERT INTO plant_logs
                     (plant_id, user_id, user_label, action, module, details,
                      ip_address, user_agent)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
                (
                    plant_id,
                    (user or {}).get("user_id"),
                    ((user or {}).get("full_name") or (user or {}).get("bnest_employee_id") or "")[:150],
                    action[:80],
                    module[:50],
                    json.dumps(json_safe(details)) if details is not None else None,
                    (client_ip(request) if request else "")[:64],
                    ((request.headers.get("user-agent", "") if request else ""))[:300],
                ),
            )
    except Exception:
        logger.exception("Failed to write audit log for action %s", action)


# ==========================================================
# AUTHENTICATION
# ----------------------------------------------------------
# Browser sessions use an HttpOnly cookie rather than a token in localStorage:
# an HttpOnly cookie cannot be read by injected JavaScript, so an XSS bug cannot
# walk off with a valid session.
# ==========================================================

def load_user(cur, user_id: int) -> Optional[dict]:
    """Load one user with their role, plant and permission flags."""
    cur.execute(
        """SELECT u.user_id, u.bnest_employee_id, u.full_name, u.email,
                  u.role_id, u.plant_id, u.department, u.phone,
                  u.is_active, u.last_login,
                  r.role_name, p.plant_code, p.plant_name
             FROM users_master u
             LEFT JOIN role_master  r ON r.role_id  = u.role_id
             LEFT JOIN plant_master p ON p.plant_id = u.plant_id
            WHERE u.user_id = %s""",
        (user_id,),
    )
    row = cur.fetchone()
    if row is None:
        return None
    user = dict(row)

    # Effective permissions come from the per-user set. Fall back to the role
    # template only if this user somehow has no rows yet (e.g. seeded a moment
    # ago), so authorization never silently returns nothing.
    cur.execute(
        """SELECT module_name, can_view, can_edit, can_delete,
                  can_acknowledge_alert, can_export
             FROM user_permission WHERE user_id = %s""",
        (user_id,),
    )
    perm_rows = cur.fetchall()
    if not perm_rows and user.get("role_id") is not None:
        cur.execute(
            """SELECT module_name, can_view, can_edit, can_delete,
                      can_acknowledge_alert, can_export
                 FROM role_permission WHERE role_id = %s""",
            (user.get("role_id"),),
        )
        perm_rows = cur.fetchall()
    permissions = {}
    for perm in perm_rows:
        perm = dict(perm)
        permissions[perm.pop("module_name")] = perm
    user["permissions"] = permissions

    # Security staff are scoped to the cameras assigned to them.
    if user.get("role_name") == "security":
        cur.execute(
            """SELECT camera_id FROM camera_security_assignment
                WHERE user_id = %s AND is_active""",
            (user_id,),
        )
        user["assigned_camera_ids"] = [r["camera_id"] for r in cur.fetchall()]
    else:
        user["assigned_camera_ids"] = []

    return user


def seed_user_permissions(cur, user_id: int, role_id: int):
    """Copy a role's permission template onto a user as their starting features.

    Replaces any existing per-user rows, so this doubles as "reset to role
    defaults" whenever a user's role changes.
    """
    cur.execute("DELETE FROM user_permission WHERE user_id = %s", (user_id,))
    cur.execute(
        """INSERT INTO user_permission
             (user_id, module_name, can_view, can_edit, can_delete,
              can_acknowledge_alert, can_export)
           SELECT %s, module_name, can_view, can_edit, can_delete,
                  can_acknowledge_alert, can_export
             FROM role_permission WHERE role_id = %s""",
        (user_id, role_id),
    )


def _write_user_permissions(cur, user_id: int, perms: dict):
    """Persist an explicit per-user permission set from a client payload.

    Only the known modules and the five known flags are honoured; anything else
    in the payload is ignored, and any missing entry defaults to False.
    """
    for module in MODULES:
        entry = perms.get(module) or {}
        values = [bool(entry.get(flag, False)) for flag in PERM_FLAGS]
        cur.execute(
            """INSERT INTO user_permission
                 (user_id, module_name, can_view, can_edit, can_delete,
                  can_acknowledge_alert, can_export)
               VALUES (%s,%s,%s,%s,%s,%s,%s)
               ON CONFLICT (user_id, module_name) DO UPDATE SET
                 can_view = EXCLUDED.can_view,
                 can_edit = EXCLUDED.can_edit,
                 can_delete = EXCLUDED.can_delete,
                 can_acknowledge_alert = EXCLUDED.can_acknowledge_alert,
                 can_export = EXCLUDED.can_export""",
            [user_id, module] + values,
        )


def create_session(cur, user_id: int, ip: str) -> str:
    """Issue a new session and return the raw token for the cookie."""
    token = secrets.token_urlsafe(32)
    cur.execute(
        """INSERT INTO user_session (token_hash, user_id, expires_at, ip_address)
           VALUES (%s,%s,%s,%s)""",
        (hash_session_token(token), user_id, utcnow() + timedelta(hours=SESSION_HOURS), ip[:64]),
    )
    return token


def current_user(request: Request) -> dict:
    """FastAPI dependency: resolve the session cookie to a user.

    Raises 401 when there is no valid session, which the frontend turns into a
    redirect to the login page.
    """
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        raise HTTPException(status_code=401, detail="Not signed in.")

    with db_cursor(commit=True) as cur:
        cur.execute(
            """SELECT session_id, user_id, expires_at
                 FROM user_session WHERE token_hash = %s""",
            (hash_session_token(token),),
        )
        session = cur.fetchone()
        if session is None:
            raise HTTPException(status_code=401, detail="Your session is no longer valid.")

        if session["expires_at"] <= utcnow():
            # Expired sessions are removed rather than left to accumulate.
            cur.execute("DELETE FROM user_session WHERE session_id = %s", (session["session_id"],))
            raise HTTPException(status_code=401, detail="Your session has expired. Please sign in again.")

        user = load_user(cur, session["user_id"])
        if user is None or not user["is_active"]:
            cur.execute("DELETE FROM user_session WHERE session_id = %s", (session["session_id"],))
            raise HTTPException(status_code=401, detail="This account is no longer active.")

        cur.execute(
            "UPDATE user_session SET last_seen_at = NOW() WHERE session_id = %s",
            (session["session_id"],),
        )
        return user


# ==========================================================
# AUTHORIZATION
# ----------------------------------------------------------
# Access decisions read the role_permission table; they are not reimplemented
# per endpoint. Super Admin is allowed everything by definition.
# ==========================================================

def is_superadmin(user: dict) -> bool:
    return (user or {}).get("role_name") == "superadmin"


def is_global_admin(user: dict) -> bool:
    """True for roles with full, all-plant access: Super Admin and Admin.

    Use this for every ACCESS and SCOPING decision ("may see/do everything",
    "all plants"). Do NOT use it for account-management decisions: an Admin has
    the same reach as a Super Admin except it cannot manage Super Admin or Admin
    accounts, and that distinction is kept in _assert_can_manage_target.
    """
    return (user or {}).get("role_name") in ("superadmin", "admin")


def has_permission(user: dict, module: str, flag: str) -> bool:
    """Check one role_permission flag for a module."""
    if is_global_admin(user):
        return True
    entry = (user or {}).get("permissions", {}).get(module)
    return bool(entry and entry.get(flag))


def require_permission(user: dict, module: str, flag: str):
    """Raise 403 unless the user's role holds this flag."""
    if not has_permission(user, module, flag):
        raise HTTPException(
            status_code=403,
            detail=f"Your role does not allow this action ({module}.{flag}).",
        )


def _assert_can_manage_target(actor: dict, target_role_name: Optional[str]):
    """Guard who may create, edit, deactivate or re-permission a given account.

    Plant scoping (same-plant only for non-admins) is enforced separately by the
    endpoints, which is where the plant ids are in hand. This covers the
    role-based rules:
      - a Super Admin may manage anyone;
      - only a Super Admin may touch a Super Admin account;
      - an Admin may manage anyone EXCEPT a Super Admin or another Admin;
      - Plant IT may not create, edit or delete a Plant Head account.
    """
    if is_superadmin(actor):
        return
    if target_role_name == "superadmin":
        raise HTTPException(status_code=403, detail="Only a Super Admin can manage a Super Admin.")
    if actor.get("role_name") == "admin" and target_role_name == "admin":
        raise HTTPException(
            status_code=403,
            detail="An Admin cannot create, edit or delete another Admin account.",
        )
    if actor.get("role_name") == "plantit" and target_role_name == "planthead":
        raise HTTPException(
            status_code=403,
            detail="Plant IT cannot create, edit or delete a Plant Head account.",
        )


def require_superadmin(user: dict):
    if not is_superadmin(user):
        raise HTTPException(status_code=403, detail="Only a Super Admin may do this.")


def require_global_admin(user: dict):
    """Allow a Super Admin or an Admin through; reject everyone else.

    For global, non-plant-scoped config acts (creating a plant, editing the
    shared catalogs, the permission matrix). An Admin shares these powers with a
    Super Admin; the only things reserved for a Super Admin are managing Super
    Admin/Admin accounts and the lock-out safety nets.
    """
    if not is_global_admin(user):
        raise HTTPException(status_code=403, detail="Only a Super Admin or Admin may do this.")


def visible_plant_ids(user: dict) -> Optional[List[int]]:
    """Plants this user may see. None means "all plants" (Super Admin).

    Returning None rather than a list of every id keeps the Super Admin path
    free of an extra query, and avoids a filter that would silently miss plants
    added later.
    """
    if is_global_admin(user):
        return None
    if user.get("plant_id"):
        return [user["plant_id"]]
    return []


def plant_scope_sql(user: dict, column: str = "plant_id"):
    """Build a WHERE fragment restricting rows to the user's plants.

    Returns (sql, params). Fails closed: a non-admin with no plant assigned sees
    nothing rather than everything.
    """
    plant_ids = visible_plant_ids(user)
    if plant_ids is None:
        return "TRUE", []
    if not plant_ids:
        return "FALSE", []
    return f"{column} = ANY(%s)", [plant_ids]


def camera_scope_sql(user: dict, column: str = "camera_id"):
    """Build a WHERE fragment for camera-bearing tables.

    Security staff are limited to the cameras assigned to them -- the "only their
    4-5 cameras" rule. Every other role falls back to plant scoping.
    """
    if is_global_admin(user):
        return "TRUE", []
    if user.get("role_name") == "security":
        camera_ids = user.get("assigned_camera_ids") or []
        if not camera_ids:
            return "FALSE", []
        return f"{column} = ANY(%s)", [camera_ids]
    return plant_scope_sql(user)


def authenticate_employee(employee_id: str, password: str):
    """Verify credentials and return (user_row_id, error_message).

    Flow, mirroring the rule Baldota's existing BNest integration follows:
      1. the configured adapter verifies the credentials
      2. on success the canonical employee code is matched against users_master;
         only employee codes an administrator has already added may open this
         application, so a valid BNest employee who is not registered here is
         still refused
      3. if BNest positively REJECTS, the local password is tried when
         AUTH_ALLOW_LOCAL_FALLBACK is on (keeps the bootstrap admin usable)
      4. if BNest is UNREACHABLE, login fails outright -- an outage must never
         widen who can get in
    """
    employee_id = (employee_id or "").strip()
    if not employee_id or not password:
        return None, "Employee ID and password are required."

    generic = "Invalid employee ID or password."
    identity_code = employee_id
    profile = {}
    provider_rejected = False

    if AUTH_ADAPTER == "bnest":
        ok, payload, error = verify_bnest_employee(employee_id, password)
        if ok:
            identity_code = extract_employee_code(payload, employee_id)
            profile = extract_profile(payload)
            # TEMP DIAGNOSTIC: log only the KEYS BNest returns on a successful
            # login (never the values), so we can confirm whether an email field
            # is present in the response. Safe to remove once verified.
            try:
                _keys = sorted((payload or {}).keys()) if isinstance(payload, dict) else type(payload).__name__
                logger.info("BNest success response keys for %s: %s", employee_id, _keys)
                logger.info(
                    "BNest extracted profile presence for %s: %s",
                    employee_id,
                    {k: bool(v) for k, v in profile.items()},
                )
            except Exception as _diag_err:
                logger.debug("BNest key diagnostic failed: %s", _diag_err)
        elif payload is None:
            # Could not verify (unreachable or misconfigured): no fallback.
            logger.warning("BNest could not verify %s: %s", employee_id, error)
            return None, error or "Unable to verify credentials right now."
        else:
            provider_rejected = True
    else:
        # AUTH_ADAPTER=local: skip BNest entirely (development).
        provider_rejected = True

    with db_cursor(commit=True) as cur:
        cur.execute(
            """SELECT user_id, password_hash, is_active
                 FROM users_master WHERE LOWER(bnest_employee_id) = LOWER(%s)""",
            (identity_code,),
        )
        row = cur.fetchone()

        # BNest may return a different spelling than the administrator recorded.
        if row is None and identity_code != employee_id:
            cur.execute(
                """SELECT user_id, password_hash, is_active
                     FROM users_master WHERE LOWER(bnest_employee_id) = LOWER(%s)""",
                (employee_id,),
            )
            row = cur.fetchone()

        if row is None:
            if provider_rejected:
                # Same message whether the account is missing or the password is
                # wrong, so this cannot be used to enumerate employee IDs.
                return None, generic
            logger.warning(
                "Employee %s authenticated with BNest but has no users_master row",
                identity_code,
            )
            return None, (
                "Your employee ID is not registered for this application. "
                "Please contact the Super Admin."
            )

        if not row["is_active"]:
            return None, "This account has been deactivated."

        # Local password fallback, only after a definite rejection.
        if provider_rejected:
            if AUTH_ADAPTER == "bnest" and not AUTH_ALLOW_LOCAL_FALLBACK:
                return None, generic
            if not verify_password(password, row["password_hash"] or ""):
                return None, generic
            if AUTH_ADAPTER == "bnest":
                logger.info("Local password fallback used for %s", employee_id)

        user_id = row["user_id"]

        # Keep the local profile in step with BNest, so an HR-side name or email
        # change does not have to be re-entered here.
        updates, params = [], []
        for column, value in (
            ("full_name", profile.get("full_name")),
            ("email", profile.get("email")),
            ("department", profile.get("department")),
            ("phone", profile.get("phone")),
        ):
            if value:
                updates.append(f"{column} = %s")
                params.append(value)
        updates.append("last_login = NOW()")
        cur.execute(
            f"UPDATE users_master SET {', '.join(updates)} WHERE user_id = %s",
            params + [user_id],
        )

        cur.execute(
            """INSERT INTO notification_preference (user_id) VALUES (%s)
               ON CONFLICT (user_id) DO NOTHING""",
            (user_id,),
        )
        return user_id, ""


# ==========================================================
# EMAIL DELIVERY
# ----------------------------------------------------------
# send_alert_email() is the single outbound seam for the whole platform. Swapping
# the internal SMTP relay for anything else touches this function only, never a
# call site.
# ==========================================================

def _smtp_ssl_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    if not SMTP_SSL_VERIFY:
        # Internal relays often use a self-signed certificate. Verification is
        # left configurable rather than silently disabled.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def send_alert_email(
    to_email: str,
    subject: str,
    text_body: str,
    html_body: Optional[str] = None,
    retries: int = 2,
    attachments: Optional[List[tuple]] = None,
) -> None:
    """Send one email. Raises on final failure so the caller can record it.

    With SMTP_HOST unset the message is logged instead of sent, which keeps the
    whole platform usable before the relay details are available.

    `attachments` is an optional list of (filename, bytes, mime_subtype) tuples,
    used by the daily Excel breach report.
    """
    if not to_email:
        raise ValueError("No recipient address")

    if DISABLE_EMAIL or not SMTP_HOST:
        note = f" [+{len(attachments)} attachment(s)]" if attachments else ""
        logger.info(
            "[email disabled] would send to %s | %s%s\n%s",
            to_email, subject, note, text_body,
        )
        return

    # A mixed container so a spreadsheet can ride alongside the readable body.
    message = MIMEMultipart("mixed")
    message["From"] = formataddr((SMTP_FROM_NAME, SMTP_FROM))
    message["To"] = to_email
    message["Subject"] = subject

    body = MIMEMultipart("alternative")
    body.attach(MIMEText(text_body, "plain", "utf-8"))
    if html_body:
        body.attach(MIMEText(html_body, "html", "utf-8"))
    message.attach(body)

    for attachment in attachments or []:
        filename, content, subtype = attachment
        part = MIMEBase("application", subtype or "octet-stream")
        part.set_payload(content)
        encoders.encode_base64(part)
        part.add_header("Content-Disposition", "attachment", filename=filename)
        message.attach(part)

    context = _smtp_ssl_context()
    last_error = None

    for attempt in range(1, retries + 1):
        try:
            if SMTP_USE_SSL:
                server = smtplib.SMTP_SSL(
                    SMTP_HOST, SMTP_PORT, timeout=SMTP_TIMEOUT, context=context
                )
            else:
                server = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=SMTP_TIMEOUT)
                if SMTP_USE_TLS:
                    server.ehlo()
                    server.starttls(context=context)
                    server.ehlo()
            try:
                if SMTP_USER and SMTP_PASSWORD:
                    try:
                        server.login(SMTP_USER, SMTP_PASSWORD)
                    except smtplib.SMTPException as auth_error:
                        # Some internal relays accept mail without AUTH.
                        logger.warning("SMTP login skipped/failed: %s", auth_error)
                server.sendmail(SMTP_FROM, [to_email], message.as_string())
            finally:
                try:
                    server.quit()
                except Exception:
                    pass
            logger.info("Email sent to %s (attempt %s)", to_email, attempt)
            return
        except Exception as exc:
            last_error = exc
            logger.warning("Email attempt %s/%s to %s failed: %s",
                           attempt, retries, to_email, exc)
            if attempt < retries:
                time.sleep(min(2 * attempt, 5))

    raise RuntimeError(f"Failed to send email to {to_email}: {last_error}")


def _html_escape(text) -> str:
    """Escape a value for safe embedding in the HTML email body."""
    return (
        str(text if text is not None else "")
        .replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        .replace('"', "&quot;").replace("'", "&#39;")
    )


def build_alert_email(alert: dict):
    """Render (subject, text_body, html_body) for one alert."""
    severity = (alert.get("severity_level") or "medium").lower()
    subject = (
        f"[{severity.upper()}] {alert.get('alert_type_name')} - "
        f"{alert.get('plant_code')} / {alert.get('camera_name')}"
    )

    detected = alert.get("detected_at")
    detected_text = detected.strftime("%Y-%m-%d %H:%M:%S %Z") if detected else "-"
    link = f"{SITE_BASE_URL}/?alert={alert.get('alert_id')}"

    lines = [
        f"{alert.get('alert_type_name')} detected",
        "",
        f"Severity        : {severity.title()}",
        f"Plant           : {alert.get('plant_code')} - {alert.get('plant_name')}",
        f"Camera          : {alert.get('camera_name')}",
    ]
    if alert.get("location_description"):
        lines.append(f"Location        : {alert['location_description']}")
    lines.append(f"Detected at     : {detected_text}")
    if alert.get("confidence_score") is not None:
        lines.append(f"Confidence      : {float(alert['confidence_score']) * 100:.1f}%")
    if (alert.get("detection_count") or 1) > 1:
        # Makes the incident model visible to the reader: this is one ongoing
        # occurrence, not a batch of alerts that went missing.
        lines.append(
            f"Detections      : {alert['detection_count']} (one ongoing occurrence)"
        )
    lines.append(f"Alert reference : #{alert.get('alert_id')}")
    if alert.get("snapshot_url"):
        lines += ["", f"Snapshot  : {alert['snapshot_url']}"]
    if alert.get("video_clip_url"):
        lines.append(f"Video clip: {alert['video_clip_url']}")
    lines += ["", f"Open and acknowledge: {link}"]
    text_body = "\n".join(lines)

    colour = {
        "critical": "#b91c1c", "high": "#c2410c",
        "medium": "#a16207", "low": "#15803d",
    }.get(severity, "#374151")

    def row(label, value):
        return (
            f'<tr><td style="padding:6px 14px 6px 0;color:#6b7280;white-space:nowrap;">'
            f"{_html_escape(label)}</td>"
            f'<td style="padding:6px 0;color:#111827;font-weight:600;">'
            f"{_html_escape(value)}</td></tr>"
        )

    rows = [
        row("Severity", severity.title()),
        row("Plant", f"{alert.get('plant_code')} - {alert.get('plant_name')}"),
        row("Camera", alert.get("camera_name")),
    ]
    if alert.get("location_description"):
        rows.append(row("Location", alert["location_description"]))
    rows.append(row("Detected at", detected_text))
    if alert.get("confidence_score") is not None:
        rows.append(row("Confidence", f"{float(alert['confidence_score']) * 100:.1f}%"))
    if (alert.get("detection_count") or 1) > 1:
        rows.append(row("Detections", f"{alert['detection_count']} (ongoing)"))
    rows.append(row("Reference", f"#{alert.get('alert_id')}"))

    snapshot_block = (
        f'<p style="margin:16px 0;"><img src="{_html_escape(alert["snapshot_url"])}" '
        f'alt="Detection snapshot" style="max-width:100%;border-radius:8px;'
        f'border:1px solid #e5e7eb;"></p>'
        if alert.get("snapshot_url") else ""
    )

    html_body = f"""<!DOCTYPE html>
<html><body style="margin:0;padding:24px;background:#f3f4f6;
font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;">
  <div style="max-width:600px;margin:0 auto;background:#fff;border-radius:12px;
              overflow:hidden;border:1px solid #e5e7eb;">
    <div style="background:{colour};color:#fff;padding:16px 24px;">
      <div style="font-size:12px;letter-spacing:.08em;text-transform:uppercase;opacity:.9;">
        {_html_escape(severity)} alert
      </div>
      <div style="font-size:20px;font-weight:700;margin-top:2px;">
        {_html_escape(alert.get('alert_type_name'))}
      </div>
    </div>
    <div style="padding:24px;">
      <table style="border-collapse:collapse;font-size:14px;">{''.join(rows)}</table>
      {snapshot_block}
      <p style="margin:24px 0;">
        <a href="{_html_escape(link)}" style="background:#1d4ed8;color:#fff;
           text-decoration:none;padding:12px 22px;border-radius:8px;font-weight:600;
           display:inline-block;">Open and acknowledge</a>
      </p>
      <p style="color:#6b7280;font-size:12px;margin:16px 0 0;border-top:1px solid #e5e7eb;
                padding-top:14px;">
        Automated message from the Baldota AI Security Surveillance Platform.
        You are receiving this because of your role or camera assignment.
      </p>
    </div>
  </div>
</body></html>"""

    return subject, text_body, html_body


def load_alert_for_email(cur, alert_id: int) -> Optional[dict]:
    """Everything the email template needs, in one query."""
    cur.execute(
        """SELECT a.alert_id, a.detected_at, a.detection_count, a.confidence_score,
                  a.snapshot_url, a.video_clip_url, a.status, a.notification_rounds,
                  a.notified_at, a.plant_id, a.camera_id,
                  t.alert_type_name, t.severity_level, t.code AS alert_type_code,
                  c.camera_name, c.location_description,
                  p.plant_code, p.plant_name, p.plant_head_user_id
             FROM alert_log a
             JOIN alert_type_master t ON t.alert_type_id = a.alert_type_id
             JOIN camera_master     c ON c.camera_id     = a.camera_id
             JOIN plant_master      p ON p.plant_id      = a.plant_id
            WHERE a.alert_id = %s""",
        (alert_id,),
    )
    row = cur.fetchone()
    return dict(row) if row else None


def resolve_recipients(cur, alert: dict) -> List[dict]:
    """Work out who should hear about this alert, and why.

    Routing order per the spec:
      1. active camera_security_assignment rows for the camera -> those guards
      2. plant_master.plant_head_user_id for the alert's plant  -> the plant head
      3. Super Admins, filtered by their own notification_preference

    Someone in more than one category appears once, keeping the most specific
    reason, so a plant head who also guards a camera does not get two copies.
    """
    recipients = {}

    def add(row, reason):
        row = dict(row)
        if not row.get("email") or not row.get("is_active"):
            return
        if row["user_id"] in recipients:
            return
        row["reason"] = reason
        recipients[row["user_id"]] = row

    # 1. Guards assigned to this specific camera.
    cur.execute(
        """SELECT u.user_id, u.full_name, u.email, u.is_active,
                  np.email_enabled, np.realtime_min_severity,
                  np.digest_enabled, np.digest_min_severity
             FROM camera_security_assignment a
             JOIN users_master u ON u.user_id = a.user_id
             LEFT JOIN notification_preference np ON np.user_id = u.user_id
            WHERE a.camera_id = %s AND a.is_active AND u.is_active""",
        (alert["camera_id"],),
    )
    for row in cur.fetchall():
        add(row, REASON_ASSIGNED_SECURITY)

    # 2. The plant head for this plant.
    if alert.get("plant_head_user_id"):
        cur.execute(
            """SELECT u.user_id, u.full_name, u.email, u.is_active,
                      np.email_enabled, np.realtime_min_severity,
                      np.digest_enabled, np.digest_min_severity
                 FROM users_master u
                 LEFT JOIN notification_preference np ON np.user_id = u.user_id
                WHERE u.user_id = %s AND u.is_active""",
            (alert["plant_head_user_id"],),
        )
        row = cur.fetchone()
        if row:
            add(row, REASON_PLANT_HEAD)

    # 3. Super Admins and Admins (both have all-plant reach).
    cur.execute(
        """SELECT u.user_id, u.full_name, u.email, u.is_active,
                  np.email_enabled, np.realtime_min_severity,
                  np.digest_enabled, np.digest_min_severity
             FROM users_master u
             JOIN role_master r ON r.role_id = u.role_id
             LEFT JOIN notification_preference np ON np.user_id = u.user_id
            WHERE r.role_name IN ('superadmin', 'admin') AND u.is_active
              AND u.email IS NOT NULL AND u.email <> ''"""
    )
    for row in cur.fetchall():
        add(row, REASON_SUPER_ADMIN)

    return list(recipients.values())


def wants_realtime(recipient: dict, severity: str) -> bool:
    """Whether this person wants an immediate email at this severity.

    Defaults to yes when no preference row exists, so a newly added user is not
    silently excluded from alerts.
    """
    if recipient.get("email_enabled") is False:
        return False
    threshold = recipient.get("realtime_min_severity") or "low"
    return severity_rank(severity) >= severity_rank(threshold)


def wants_digest(recipient: dict, severity: str) -> bool:
    """Whether this severity belongs in this person's periodic digest instead."""
    if recipient.get("email_enabled") is False or not recipient.get("digest_enabled"):
        return False
    if wants_realtime(recipient, severity):
        return False
    floor = recipient.get("digest_min_severity") or "low"
    return severity_rank(severity) >= severity_rank(floor)


def notify_alert(alert_id: int, force: bool = False) -> dict:
    """Email everyone who should know about this alert.

    A notification_log row is written per recipient BEFORE the send is attempted,
    so a crash mid-delivery still leaves an auditable record and the retry sweep
    can finish the job.
    """
    with db_cursor(commit=True) as cur:
        alert = load_alert_for_email(cur, alert_id)
        if alert is None:
            logger.warning("notify_alert: alert %s no longer exists", alert_id)
            return {"error": "alert not found"}

        recipients = resolve_recipients(cur, alert)
        subject, text_body, html_body = build_alert_email(alert)
        severity = alert.get("severity_level") or "medium"

        pending = []
        skipped = deferred = 0

        for recipient in recipients:
            if not force and not wants_realtime(recipient, severity):
                if wants_digest(recipient, severity):
                    deferred += 1
                else:
                    skipped += 1
                continue

            cur.execute(
                """INSERT INTO notification_log
                     (alert_id, sent_to_user_id, recipient_email, channel,
                      status, subject, reason)
                   VALUES (%s,%s,%s,'email','pending',%s,%s)
                   RETURNING notification_id""",
                (alert_id, recipient["user_id"], recipient["email"],
                 subject[:300], recipient["reason"]),
            )
            pending.append((cur.fetchone()["notification_id"], recipient["email"]))

        cur.execute(
            """UPDATE alert_log
                  SET notified_at = NOW(),
                      notification_rounds = COALESCE(notification_rounds,0) + 1
                WHERE alert_id = %s""",
            (alert_id,),
        )

    # Sending happens outside the transaction above: SMTP can be slow, and a
    # database transaction should not be held open across a network call.
    sent = failed = 0
    for notification_id, email in pending:
        try:
            send_alert_email(email, subject, text_body, html_body)
        except Exception as exc:
            # One bad address must not stop the remaining recipients.
            logger.warning("Alert %s: email to %s failed: %s", alert_id, email, exc)
            with db_cursor(commit=True) as cur:
                cur.execute(
                    """UPDATE notification_log
                          SET status='failed', error_message=%s
                        WHERE notification_id=%s""",
                    (str(exc)[:1000], notification_id),
                )
            failed += 1
            continue

        with db_cursor(commit=True) as cur:
            cur.execute(
                """UPDATE notification_log
                      SET status='sent', sent_at=NOW()
                    WHERE notification_id=%s""",
                (notification_id,),
            )
        sent += 1

    result = {
        "alert_id": alert_id, "sent": sent, "failed": failed,
        "skipped": skipped, "digest_deferred": deferred,
    }
    logger.info("Notified alert %s: %s", alert_id, result)
    return result


# ==========================================================
# ALERT INGESTION  (the "smart alerting" rule)
# ----------------------------------------------------------
# The requirement: alerts should go out once per truck, once per fire -- NOT
# every time the condition is still detected until the truck finally moves away.
#
# The detection service reports the same condition on every frame it still sees
# it. One alert (and one email) per detection would mean thousands of emails for
# a single parked truck. So an alert_log row is an INCIDENT with a lifetime:
#
#     first detection    -> create incident, send ONE round of emails
#     more detections    -> fold in: last_seen_at moves, detection_count grows,
#                           best snapshot and confidence kept, NO new email
#     detections stop    -> close_stale_incidents() closes it after its quiet
#                           window
#     detection after    -> a genuinely NEW occurrence, so it alerts again
#
# Object identity: when the detection service supplies a tracker id
# (external_object_id), two trucks in the same frame stay two incidents. Without
# one, all detections of the same type on the same camera collapse into a single
# incident, which is the safest default.
# ==========================================================
  
class IngestionError(Exception):
    """The payload could not be turned into an alert."""

    def __init__(self, message: str, field: str = None):
        super().__init__(message)
        self.message = message
        self.field = field


def _coerce_confidence(value):
    """Normalise a confidence score to a 0-1 Decimal, or None.

    Accepts either 0-1 or 0-100, because detection services differ.
    """
    if value in (None, ""):
        return None
    try:
        score = Decimal(str(value))
    except (InvalidOperation, TypeError, ValueError):
        raise IngestionError("confidence_score must be a number.", "confidence_score")
    if score > 1:
        score = score / Decimal(100)
    if score < 0 or score > 1:
        raise IngestionError(
            "confidence_score must be between 0 and 1 (or 0 and 100).", "confidence_score"
        )
    return score.quantize(Decimal("0.0001"))


def _parse_detected_at(value):
    """Accept an ISO timestamp or None, always returning an aware datetime."""
    if not value:
        return utcnow()
    if isinstance(value, datetime):
        moment = value
    else:
        try:
            moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            raise IngestionError(
                "detected_at must be an ISO 8601 timestamp.", "detected_at"
            )
    if moment.tzinfo is None:
        # A naive timestamp is assumed to be UTC rather than silently taking on
        # the server's local zone, which would shift every alert.
        moment = moment.replace(tzinfo=timezone.utc)
    return moment


def resolve_camera(cur, camera_id=None, camera_code=None) -> dict:
    """Find the camera by numeric id or by its stable code."""
    if camera_id not in (None, ""):
        cur.execute(
            "SELECT camera_id, plant_id, camera_name FROM camera_master WHERE camera_id = %s",
            (camera_id,),
        )
        row = cur.fetchone()
        if row is None:
            raise IngestionError(f"No camera with id {camera_id}.", "camera_id")
        return dict(row)

    if camera_code:
        cur.execute(
            "SELECT camera_id, plant_id, camera_name FROM camera_master WHERE camera_code = %s",
            (str(camera_code).strip(),),
        )
        row = cur.fetchone()
        if row is None:
            raise IngestionError(f"No camera with code {camera_code!r}.", "camera_code")
        return dict(row)

    raise IngestionError("Either camera_id or camera_code is required.", "camera_id")


def resolve_alert_type(cur, alert_type_code=None, alert_type_id=None) -> dict:
    """Find the alert type by code (preferred) or numeric id."""
    if alert_type_code:
        cur.execute(
            """SELECT alert_type_id, code, severity_level, is_active,
                      dedup_window_seconds, auto_close_seconds, renotify_after_seconds
                 FROM alert_type_master WHERE UPPER(code) = UPPER(%s)""",
            (str(alert_type_code).strip(),),
        )
        row = cur.fetchone()
        if row is None:
            raise IngestionError(
                f"Unknown alert type code {alert_type_code!r}.", "alert_type_code"
            )
    elif alert_type_id not in (None, ""):
        cur.execute(
            """SELECT alert_type_id, code, severity_level, is_active,
                      dedup_window_seconds, auto_close_seconds, renotify_after_seconds
                 FROM alert_type_master WHERE alert_type_id = %s""",
            (alert_type_id,),
        )
        row = cur.fetchone()
        if row is None:
            raise IngestionError(f"No alert type with id {alert_type_id}.", "alert_type_id")
    else:
        raise IngestionError(
            "Either alert_type_code or alert_type_id is required.", "alert_type_code"
        )

    alert_type = dict(row)
    if not alert_type["is_active"]:
        raise IngestionError(
            f"Alert type {alert_type['code']} is disabled.", "alert_type_code"
        )
    return alert_type


def effective_dedup_window(alert_type: dict) -> int:
    value = alert_type.get("dedup_window_seconds")
    return ALERT_DEFAULT_DEDUP_WINDOW_SECONDS if value is None else value


def effective_auto_close(alert_type: dict) -> int:
    value = alert_type.get("auto_close_seconds")
    return ALERT_DEFAULT_AUTO_CLOSE_SECONDS if value is None else value


def _enrich_plate_color_metadata(cur, metadata: dict) -> dict:
    """Attach the current plate-colour display fields to a PLATE_COLOR alert.

    The detector sends only the detected colour code; the server looks up the
    editable master so the direction text and display colour stay current
    without restarting the worker.
    """
    color_code = str((metadata or {}).get("plate_color_code") or "").strip().lower()
    enriched = dict(metadata or {})
    if not color_code:
        enriched.setdefault("direction_text", "")
        enriched.setdefault("hex_color", "#888888")
        return enriched
    cur.execute(
        """SELECT color_code, color_name, direction_text, hex_color
             FROM plate_color_master WHERE LOWER(color_code) = %s""",
        (color_code,),
    )
    row = cur.fetchone()
    if row:
        enriched.update({
            "color_code": row["color_code"],
            "color_name": row["color_name"],
            "direction_text": row["direction_text"] or "",
            "hex_color": row["hex_color"] or "#888888",
        })
    else:
        enriched.setdefault("color_name", color_code)
        enriched.setdefault("direction_text", "")
        enriched.setdefault("hex_color", "#888888")
    return enriched


def _should_renotify(incident: dict, alert_type: dict, now: datetime) -> bool:
    """Whether an ongoing incident is due a reminder email.

    Only alert types that opt in (renotify_after_seconds) ever re-notify, so this
    cannot reintroduce per-frame spam. An incident somebody is already handling is
    left alone.
    """
    interval = alert_type.get("renotify_after_seconds")
    if not interval:
        return False
    if incident.get("status") in ("resolved", "false_positive", "in_progress"):
        return False
    if incident.get("notified_at") is None:
        return True
    return (now - incident["notified_at"]).total_seconds() >= interval


def ingest_detection(payload: dict):
    """Record one detection. Returns (alert_id, created, notify).

    `notify` is separate from `created` because a still-open incident may be due
    a reminder (FIRE re-notifying every 15 minutes) without being new.
    """
    now = utcnow()

    with db_cursor(commit=True) as cur:
        camera = resolve_camera(cur, payload.get("camera_id"), payload.get("camera_code"))
        alert_type = resolve_alert_type(
            cur, payload.get("alert_type_code"), payload.get("alert_type_id")
        )

        # A plant-scoped API key may only raise alerts for its own site, so a
        # compromised edge box cannot fabricate events at another plant.
        restrict_plant_id = payload.get("_restrict_plant_id")
        if restrict_plant_id and camera["plant_id"] != restrict_plant_id:
            raise IngestionError(
                f"This API key is not permitted to raise alerts for camera "
                f"{camera['camera_id']}, which belongs to another plant.",
                "camera_id",
            )

        detected_at = _parse_detected_at(payload.get("detected_at"))
        object_id = str(payload.get("external_object_id") or "").strip()[:100]
        event_id = str(payload.get("external_event_id") or "").strip()[:100]
        confidence = _coerce_confidence(payload.get("confidence_score"))
        snapshot_url = str(payload.get("snapshot_url") or "").strip()[:1000] or None
        clip_url = str(payload.get("video_clip_url") or "").strip()[:1000] or None
        metadata = payload.get("detection_metadata") or payload.get("metadata")
        # Plate colour is a display-only feature: the worker sends just the
        # detected colour code; the server attaches the editable direction
        # text and display colour so a master edit takes effect at once.
        if isinstance(metadata, dict) and alert_type["code"] == "PLATE_COLOR":
            metadata = _enrich_plate_color_metadata(cur, metadata)
        metadata_json = json.dumps(metadata) if metadata is not None else None

        # A repeated external_event_id means the caller retried. Return the
        # existing incident rather than duplicating it.
        if event_id:
            cur.execute(
                "SELECT alert_id FROM alert_log WHERE external_event_id = %s", (event_id,)
            )
            existing = cur.fetchone()
            if existing:
                logger.info(
                    "Ingest replay for external_event_id=%s -> alert %s",
                    event_id, existing["alert_id"],
                )
                return existing["alert_id"], False, False

        # ---- Is this the same occurrence we are already tracking? ----
        # FOR UPDATE serialises concurrent detections for the same camera+type,
        # so two workers cannot both decide they are the first and create two
        # incidents (and two emails) for one event.
        window = effective_dedup_window(alert_type)
        cur.execute(
            """SELECT alert_id, detection_count, snapshot_url, video_clip_url,
                      max_confidence_score, notified_at, status, last_seen_at
                 FROM alert_log
                WHERE camera_id = %s
                  AND alert_type_id = %s
                  AND COALESCE(external_object_id,'') = %s
                  AND is_open
                  AND last_seen_at >= %s
                ORDER BY last_seen_at DESC
                LIMIT 1
                FOR UPDATE""",
            (
                camera["camera_id"],
                alert_type["alert_type_id"],
                object_id,
                now - timedelta(seconds=window),
            ),
        )
        incident = cur.fetchone()

        if incident is not None:
            incident = dict(incident)
            # ---- Fold the detection into the occurrence already tracked ----
            cur.execute(
                """UPDATE alert_log
                      SET last_seen_at    = GREATEST(last_seen_at, %s),
                          detection_count = detection_count + 1,
                          confidence_score = COALESCE(%s, confidence_score),
                          max_confidence_score = GREATEST(
                              COALESCE(max_confidence_score, 0), COALESCE(%s, 0)
                          ),
                          -- keep the first snapshot, only fill a gap
                          snapshot_url    = COALESCE(snapshot_url, %s),
                          -- a clip usually only exists once the event ended,
                          -- so let a newer one replace it
                          video_clip_url  = COALESCE(%s, video_clip_url),
                          detection_metadata = COALESCE(%s::jsonb, detection_metadata)
                    WHERE alert_id = %s
                RETURNING detection_count""",
                (
                    detected_at, confidence, confidence,
                    snapshot_url, clip_url, metadata_json,
                    incident["alert_id"],
                ),
            )
            new_count = cur.fetchone()["detection_count"]
            notify = _should_renotify(incident, alert_type, now)
            logger.debug(
                "Folded detection into alert %s (count=%s, notify=%s)",
                incident["alert_id"], new_count, notify,
            )
            return incident["alert_id"], False, notify

        # ---- A new real-world occurrence ----
        try:
            cur.execute(
                """INSERT INTO alert_log
                     (camera_id, alert_type_id, plant_id,
                      detected_at, last_seen_at, detection_count, is_open,
                      external_object_id, external_event_id,
                      snapshot_url, video_clip_url,
                      confidence_score, max_confidence_score, detection_metadata,
                      status)
                   VALUES (%s,%s,%s,%s,%s,1,TRUE,%s,%s,%s,%s,%s,%s,%s::jsonb,'new')
                   RETURNING alert_id""",
                (
                    camera["camera_id"], alert_type["alert_type_id"], camera["plant_id"],
                    detected_at, detected_at,
                    object_id, event_id,
                    snapshot_url, clip_url,
                    confidence, confidence, metadata_json,
                ),
            )
            alert_id = cur.fetchone()["alert_id"]
        except psycopg2.errors.UniqueViolation:
            # Two callers raced on the same external_event_id; the other won.
            cur.execute(
                "SELECT alert_id FROM alert_log WHERE external_event_id = %s", (event_id,)
            )
            existing = cur.fetchone()
            if existing:
                return existing["alert_id"], False, False
            raise

    logger.info(
        "New alert %s: %s on camera %s", alert_id, alert_type["code"], camera["camera_name"]
    )
    # Display-only alert types (e.g. PLATE_COLOR) are recorded and shown on the
    # feed/external display, but never emailed.
    return alert_id, True, alert_type["code"] not in DISPLAY_ONLY_ALERT_TYPES


def close_stale_incidents() -> int:
    """Close incidents whose detections have stopped arriving.

    This is what allows the next detection to count as a new occurrence: a truck
    that leaves and comes back alerts again, while one that never moved stays a
    single alert. Grouped by alert type so each one's own quiet window applies.
    """
    closed = 0
    with db_cursor(commit=True) as cur:
        cur.execute(
            """SELECT alert_type_id, auto_close_seconds FROM alert_type_master"""
        )
        for row in cur.fetchall():
            seconds = row["auto_close_seconds"]
            if seconds is None:
                seconds = ALERT_DEFAULT_AUTO_CLOSE_SECONDS
            cur.execute(
                """UPDATE alert_log
                      SET is_open = FALSE, closed_at = NOW()
                    WHERE alert_type_id = %s
                      AND is_open
                      AND last_seen_at < NOW() - (%s * INTERVAL '1 second')""",
                (row["alert_type_id"], seconds),
            )
            closed += cur.rowcount

    if closed:
        logger.info("Closed %s stale alert incidents", closed)
    return closed


def process_detection(payload: dict) -> dict:
    """Ingest one detection and send email if it warrants it.

    Runs in a FastAPI background task so the HTTP response returns immediately.
    That is what keeps a burst of simultaneous detections (a real fire tripping
    several cameras at once) from blocking the API.
    """
    try:
        alert_id, created, notify = ingest_detection(payload)
    except IngestionError as exc:
        # A malformed payload will never succeed, so it is dropped, not retried.
        logger.warning("Rejected detection payload: %s", exc.message)
        return {"error": exc.message, "field": exc.field}
    except Exception:
        logger.exception("Unexpected error ingesting detection")
        return {"error": "internal error"}

    if notify:
        try:
            notify_alert(alert_id)
        except Exception:
            logger.exception("Notification failed for alert %s", alert_id)

    return {"alert_id": alert_id, "created": created, "notified": notify}


# ==========================================================
# API-KEY AUTHENTICATION (machine clients)
# ----------------------------------------------------------
# The detection service is a machine, so it uses neither the session nor a
# password. It sends X-API-Key. Only a hash of the key is stored, an optional IP
# allowlist can pin a key to known edge hosts, and comparison is constant-time.
# ==========================================================

def _ip_allowed(allowed_ips: str, address: str) -> bool:
    """Check an address against a comma-separated allowlist (blank = allow all)."""
    raw = (allowed_ips or "").strip()
    if not raw:
        return True
    if not address:
        return False
    try:
        candidate = ipaddress.ip_address(address)
    except ValueError:
        return False

    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        try:
            if "/" in entry:
                if candidate in ipaddress.ip_network(entry, strict=False):
                    return True
            elif candidate == ipaddress.ip_address(entry):
                return True
        except ValueError:
            logger.warning("Unparseable allowed_ips entry %r", entry)
    return False


def require_service_client(request: Request) -> dict:
    """FastAPI dependency: authenticate the calling machine client."""
    raw_key = (request.headers.get("x-api-key") or "").strip()
    if not raw_key:
        raise HTTPException(
            status_code=401,
            detail="An X-API-Key header is required to submit detections.",
        )

    address = client_ip(request)

    with db_cursor(commit=True) as cur:
        # The stored prefix narrows the candidate set so we do not hash against
        # every client on every call. It is not a secret by itself.
        cur.execute(
            """SELECT client_id, name, key_hash, plant_id, allowed_ips, request_count
                 FROM service_client
                WHERE key_prefix = %s AND is_active""",
            (raw_key[:8],),
        )
        for row in cur.fetchall():
            client = dict(row)
            if not verify_password(raw_key, client["key_hash"]):
                continue

            if not _ip_allowed(client["allowed_ips"], address):
                logger.warning(
                    "Service client %s presented a valid key from disallowed address %s",
                    client["name"], address,
                )
                raise HTTPException(
                    status_code=403,
                    detail="This API key is not permitted from your network address.",
                )

            # Usage counters make an unexpectedly silent or chatty edge box visible.
            cur.execute(
                """UPDATE service_client
                      SET last_used_at = NOW(), request_count = request_count + 1
                    WHERE client_id = %s""",
                (client["client_id"],),
            )
            return client

    logger.warning("Rejected ingestion request with an invalid API key from %s", address)
    raise HTTPException(status_code=401, detail="Invalid API key.")


# ==========================================================
# CAMERA HEALTH
# ----------------------------------------------------------
# Deliberately a TCP reachability probe, not an RTSP decode. Opening and decoding
# 250-350 streams would need the very media pipeline this backend is designed to
# stay out of. A TCP connect to the camera's RTSP port answers the operational
# question ("is the device up and listening?") at negligible cost, and the AI
# service -- already decoding every stream -- remains the authority on whether
# frames are actually flowing.
# ==========================================================

def parse_rtsp_target(rtsp_url: str):
    """Extract (host, port) from an RTSP URL, defaulting to port 554."""
    if not rtsp_url:
        return None, None
    parsed = urlparse(rtsp_url if "://" in rtsp_url else f"rtsp://{rtsp_url}")
    return parsed.hostname, (parsed.port or 554)


def probe_camera(rtsp_url: str, timeout: int = None):
    """Probe one camera. Returns (status, latency_ms, error_message)."""
    timeout = timeout or CAMERA_HEALTH_CHECK_TIMEOUT
    host, port = parse_rtsp_target(rtsp_url)
    if not host:
        return "offline", None, "RTSP URL has no resolvable host"

    started = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return "online", int((time.perf_counter() - started) * 1000), ""
    except socket.timeout:
        return "offline", None, f"Timed out after {timeout}s"
    except OSError as exc:
        # Covers refused connections, DNS failures and unreachable networks.
        return "offline", None, str(exc)[:500]


def record_health(camera_id: int, previous_status: str, stream_status: str,
                  latency_ms=None, error_message=""):
    """Persist a health result, keeping history only when it is worth keeping.

    A row is written when the status CHANGED, or when the newest row for this
    camera is older than CAMERA_HEARTBEAT_SECONDS. The live state always goes
    onto camera_master, so the dashboard is accurate either way. Returns
    (wrote_row, status_changed).
    """
    status_changed = (previous_status or "") != stream_status
    write_row = status_changed

    with db_cursor(commit=True) as cur:
        if not write_row:
            cur.execute(
                """SELECT checked_at FROM camera_health_log
                    WHERE camera_id = %s ORDER BY checked_at DESC LIMIT 1""",
                (camera_id,),
            )
            latest = cur.fetchone()
            if latest is None:
                write_row = True
            else:
                age = (utcnow() - latest["checked_at"]).total_seconds()
                write_row = age >= CAMERA_HEARTBEAT_SECONDS

        if write_row:
            cur.execute(
                """INSERT INTO camera_health_log
                     (camera_id, stream_status, latency_ms, error_message, is_status_change)
                   VALUES (%s,%s,%s,%s,%s)""",
                (camera_id, stream_status, latency_ms, error_message or "", status_changed),
            )

        if stream_status == "online":
            cur.execute(
                """UPDATE camera_master
                      SET last_stream_status=%s, last_checked_at=NOW(), last_online_at=NOW()
                    WHERE camera_id=%s""",
                (stream_status, camera_id),
            )
        else:
            cur.execute(
                """UPDATE camera_master
                      SET last_stream_status=%s, last_checked_at=NOW()
                    WHERE camera_id=%s""",
                (stream_status, camera_id),
            )

    if status_changed:
        logger.info("Camera %s went %s", camera_id, stream_status)
    return write_row, status_changed


def sweep_camera_health() -> dict:
    """Poll every active camera and record status changes."""
    with db_cursor() as cur:
        cur.execute(
            """SELECT camera_id, rtsp_url, last_stream_status
                 FROM camera_master
                WHERE status = 'active' AND deleted_at IS NULL"""
        )
        cameras = [dict(row) for row in cur.fetchall()]

    if not cameras:
        return {"checked": 0}

    online = offline = 0
    for camera in cameras:
        try:
            stream_status, latency, error = probe_camera(camera["rtsp_url"])
            record_health(
                camera["camera_id"], camera["last_stream_status"],
                stream_status, latency, error,
            )
            if stream_status == "online":
                online += 1
            else:
                offline += 1
        except Exception:
            # One bad camera must not abort the whole sweep.
            logger.exception("Health probe failed for camera %s", camera["camera_id"])

    logger.info("Camera health sweep: %s checked, %s online, %s offline",
                len(cameras), online, offline)
    return {"checked": len(cameras), "online": online, "offline": offline}


def purge_old_health_logs() -> dict:
    """Delete health rows past the retention window.

    Even writing only status changes and heartbeats, this table is append-only
    and needs a ceiling. Status-change rows are kept twice as long because they
    are the ones with diagnostic value.
    """
    with db_cursor(commit=True) as cur:
        cur.execute(
            """DELETE FROM camera_health_log
                WHERE is_status_change = FALSE
                  AND checked_at < NOW() - (%s * INTERVAL '1 day')""",
            (CAMERA_HEALTH_RETENTION_DAYS,),
        )
        heartbeats = cur.rowcount
        cur.execute(
            """DELETE FROM camera_health_log
                WHERE is_status_change = TRUE
                  AND checked_at < NOW() - (%s * INTERVAL '1 day')""",
            (CAMERA_HEALTH_RETENTION_DAYS * 2,),
        )
        changes = cur.rowcount

    if heartbeats or changes:
        logger.info("Purged %s heartbeat and %s status-change health rows",
                    heartbeats, changes)
    return {"heartbeats_deleted": heartbeats, "status_changes_deleted": changes}


def renotify_open_incidents() -> dict:
    """Remind recipients about still-open incidents that opted into reminders.

    Only alert types with renotify_after_seconds set are chased, and an incident
    somebody has already taken on is left alone.
    """
    with db_cursor() as cur:
        cur.execute(
            """SELECT a.alert_id
                 FROM alert_log a
                 JOIN alert_type_master t ON t.alert_type_id = a.alert_type_id
                WHERE a.is_open
                  AND t.renotify_after_seconds IS NOT NULL
                  AND a.status IN ('new','acknowledged')
                  AND (a.notified_at IS NULL
                       OR a.notified_at < NOW()
                          - (t.renotify_after_seconds * INTERVAL '1 second'))"""
        )
        alert_ids = [row["alert_id"] for row in cur.fetchall()]

    for alert_id in alert_ids:
        try:
            notify_alert(alert_id, force=True)
        except Exception:
            logger.exception("Re-notification failed for alert %s", alert_id)

    if alert_ids:
        logger.info("Re-notified %s ongoing incidents", len(alert_ids))
    return {"renotified": alert_ids}


def retry_failed_notifications(max_attempts: int = 3) -> dict:
    """Retry notification_log rows that failed to send.

    This is why notification_log exists: without it a failed email would be both
    invisible and unrecoverable.
    """
    with db_cursor() as cur:
        cur.execute(
            """SELECT notification_id, alert_id, recipient_email, retry_count
                 FROM notification_log
                WHERE status = 'failed' AND retry_count < %s
                ORDER BY created_at
                LIMIT 200""",
            (max_attempts,),
        )
        stuck = [dict(row) for row in cur.fetchall()]

    recovered = exhausted = 0
    for row in stuck:
        with db_cursor() as cur:
            alert = load_alert_for_email(cur, row["alert_id"])
        if alert is None or not row["recipient_email"]:
            with db_cursor(commit=True) as cur:
                cur.execute(
                    """UPDATE notification_log
                          SET retry_count=%s, error_message='No recipient or alert record.'
                        WHERE notification_id=%s""",
                    (max_attempts, row["notification_id"]),
                )
            exhausted += 1
            continue

        subject, text_body, html_body = build_alert_email(alert)
        try:
            send_alert_email(row["recipient_email"], subject, text_body, html_body)
        except Exception as exc:
            with db_cursor(commit=True) as cur:
                cur.execute(
                    """UPDATE notification_log
                          SET retry_count = retry_count + 1, error_message = %s
                        WHERE notification_id = %s""",
                    (str(exc)[:1000], row["notification_id"]),
                )
            if row["retry_count"] + 1 >= max_attempts:
                exhausted += 1
            continue

        with db_cursor(commit=True) as cur:
            cur.execute(
                """UPDATE notification_log
                      SET status='sent', sent_at=NOW(),
                          retry_count = retry_count + 1, error_message=''
                    WHERE notification_id=%s""",
                (row["notification_id"],),
            )
        recovered += 1

    if recovered or exhausted:
        logger.info("Notification retry sweep: %s recovered, %s gave up",
                    recovered, exhausted)
    return {"recovered": recovered, "exhausted": exhausted}


def send_digests() -> dict:
    """Send periodic summaries to users who opted for a digest.

    Covers alerts that were below each person's real-time threshold, so quieter
    activity still reaches them without an email per event.
    """
    now = utcnow()
    sent = 0

    with db_cursor() as cur:
        cur.execute(
            """SELECT np.preference_id, np.user_id, np.realtime_min_severity,
                      np.digest_min_severity, np.digest_interval_hours,
                      np.last_digest_sent_at,
                      u.email, u.full_name, u.plant_id,
                      r.role_name
                 FROM notification_preference np
                 JOIN users_master u ON u.user_id = np.user_id
                 LEFT JOIN role_master r ON r.role_id = u.role_id
                WHERE np.email_enabled AND np.digest_enabled
                  AND u.is_active AND u.email IS NOT NULL AND u.email <> ''"""
        )
        candidates = [dict(row) for row in cur.fetchall()]

    for person in candidates:
        interval = timedelta(hours=max(1, person["digest_interval_hours"] or 24))
        if person["last_digest_sent_at"] and now - person["last_digest_sent_at"] < interval:
            continue
        since = person["last_digest_sent_at"] or (now - interval)

        # Scope the digest exactly as the dashboard would for this person.
        user_view = {
            "role_name": person["role_name"],
            "plant_id": person["plant_id"],
            "assigned_camera_ids": [],
        }
        if person["role_name"] == "security":
            with db_cursor() as cur:
                cur.execute(
                    """SELECT camera_id FROM camera_security_assignment
                        WHERE user_id=%s AND is_active""",
                    (person["user_id"],),
                )
                user_view["assigned_camera_ids"] = [r["camera_id"] for r in cur.fetchall()]

        scope_sql, scope_params = camera_scope_sql(user_view, "a.camera_id")
        if scope_sql == "FALSE":
            continue
        # plant_scope_sql returns a plant_id predicate; qualify it for this query.
        scope_sql = scope_sql.replace("plant_id = ANY", "a.plant_id = ANY")

        floor = severity_rank(person["digest_min_severity"] or "low")
        ceiling = severity_rank(person["realtime_min_severity"] or "low")

        with db_cursor() as cur:
            cur.execute(
                f"""SELECT a.alert_id, a.detected_at, t.alert_type_name, t.severity_level,
                           p.plant_code, c.camera_name
                      FROM alert_log a
                      JOIN alert_type_master t ON t.alert_type_id = a.alert_type_id
                      JOIN plant_master      p ON p.plant_id      = a.plant_id
                      JOIN camera_master     c ON c.camera_id     = a.camera_id
                     WHERE a.detected_at >= %s AND {scope_sql}
                     ORDER BY a.detected_at DESC
                     LIMIT 500""",
                [since] + scope_params,
            )
            rows = [
                dict(r) for r in cur.fetchall()
                if floor <= severity_rank(r["severity_level"]) < ceiling
            ]

        if not rows:
            with db_cursor(commit=True) as cur:
                cur.execute(
                    "UPDATE notification_preference SET last_digest_sent_at=NOW() WHERE preference_id=%s",
                    (person["preference_id"],),
                )
            continue

        lines = [f"{len(rows)} alert(s) since {since:%Y-%m-%d %H:%M}", ""]
        for row in rows:
            lines.append(
                f"  [{(row['severity_level'] or '').title()}] {row['alert_type_name']} - "
                f"{row['plant_code']}/{row['camera_name']} at "
                f"{row['detected_at']:%Y-%m-%d %H:%M} (#{row['alert_id']})"
            )
        subject = f"Alert digest: {len(rows)} alert(s)"

        try:
            send_alert_email(person["email"], subject, "\n".join(lines))
        except Exception as exc:
            logger.warning("Digest to %s failed: %s", person["email"], exc)
            continue

        with db_cursor(commit=True) as cur:
            cur.execute(
                """INSERT INTO notification_log
                     (alert_id, sent_to_user_id, recipient_email, status, subject,
                      reason, is_digest, sent_at)
                   VALUES (%s,%s,%s,'sent',%s,'digest',TRUE,NOW())""",
                (rows[0]["alert_id"], person["user_id"], person["email"], subject[:300]),
            )
            cur.execute(
                "UPDATE notification_preference SET last_digest_sent_at=NOW() WHERE preference_id=%s",
                (person["preference_id"],),
            )
        sent += 1

    return {"digests_sent": sent}


def purge_expired_sessions() -> int:
    with db_cursor(commit=True) as cur:
        cur.execute("DELETE FROM user_session WHERE expires_at < NOW()")
        return cur.rowcount


# ==========================================================
# DAILY BREACH REPORT  (Excel digest, once per day)
# ----------------------------------------------------------
# A once-a-day spreadsheet of the previous day's alerts. Super Admins receive a
# workbook covering every plant; each Plant Head receives their own plant only.
# There is no per-person identity in a detection (the platform does not do face
# recognition), so the report lists the event, camera, zone, time and snapshot
# link rather than an employee code or name.
# ==========================================================

def _fetch_report_alerts(cur, day_start, day_end, plant_id: Optional[int]):
    """All alerts detected within [day_start, day_end), optionally one plant."""
    where = ["a.detected_at >= %s", "a.detected_at < %s"]
    params = [day_start, day_end]
    if plant_id:
        where.append("a.plant_id = %s")
        params.append(plant_id)
    cur.execute(
        f"""SELECT a.alert_id, a.detected_at, a.last_seen_at, a.detection_count,
                   a.confidence_score, a.max_confidence_score, a.status,
                   a.snapshot_url, a.is_open,
                   t.alert_type_name, t.severity_level,
                   p.plant_code, p.plant_name,
                   c.camera_name, c.location_description
              FROM alert_log a
              JOIN alert_type_master t ON t.alert_type_id = a.alert_type_id
              JOIN plant_master      p ON p.plant_id      = a.plant_id
              JOIN camera_master     c ON c.camera_id     = a.camera_id
             WHERE {' AND '.join(where)}
             ORDER BY p.plant_code, a.detected_at""",
        params,
    )
    return [dict(r) for r in cur.fetchall()]


def _build_breach_workbook(alerts: List[dict], title: str, day_label: str) -> bytes:
    """Render the alert rows into an .xlsx workbook and return its bytes."""
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side

    wb = Workbook()
    ws = wb.active
    ws.title = "Breaches"

    headers = [
        "#", "Alert type", "Severity", "Plant", "Camera", "Location",
        "First detected", "Last seen", "Detections", "Peak confidence",
        "Status", "Still open", "Snapshot", "Reference",
    ]

    heading = ws.cell(row=1, column=1, value=f"{title}  -  {day_label}")
    heading.font = Font(size=14, bold=True, color="FFFFFF")
    heading.fill = PatternFill("solid", fgColor="1D4ED8")
    heading.alignment = Alignment(vertical="center")
    ws.merge_cells(start_row=1, start_column=1, end_row=1, end_column=len(headers))
    ws.row_dimensions[1].height = 24

    summary = ws.cell(row=2, column=1, value=f"{len(alerts)} alert(s) in this period.")
    summary.font = Font(italic=True, color="6B7280")
    ws.merge_cells(start_row=2, start_column=1, end_row=2, end_column=len(headers))

    header_row = 4
    thin = Side(style="thin", color="D1D5DB")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)
    for col, label in enumerate(headers, start=1):
        cell = ws.cell(row=header_row, column=col, value=label)
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="374151")
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = border

    severity_fill = {
        "critical": "FEE2E2", "high": "FFEDD5",
        "medium": "FEF9C3", "low": "DCFCE7",
    }

    def _fmt(dt):
        return dt.strftime("%Y-%m-%d %H:%M:%S") if dt else "-"

    for i, a in enumerate(alerts, start=1):
        r = header_row + i
        sev = (a.get("severity_level") or "").lower()
        conf = a.get("max_confidence_score") or a.get("confidence_score")
        conf_text = f"{float(conf) * 100:.1f}%" if conf is not None else "-"
        snap = a.get("snapshot_url") or ""
        if snap and snap.startswith("/"):
            snap = SITE_BASE_URL + snap
        values = [
            i, a.get("alert_type_name"), sev.title(), a.get("plant_code"),
            a.get("camera_name"), a.get("location_description") or "-",
            _fmt(a.get("detected_at")), _fmt(a.get("last_seen_at")),
            a.get("detection_count") or 1, conf_text,
            (a.get("status") or "").replace("_", " ").title(),
            "Yes" if a.get("is_open") else "No",
            snap or "-", f"#{a.get('alert_id')}",
        ]
        for col, value in enumerate(values, start=1):
            cell = ws.cell(row=r, column=col, value=value)
            cell.border = border
            cell.alignment = Alignment(vertical="center", wrap_text=(col in (7,)))
            if col == 3 and sev in severity_fill:
                cell.fill = PatternFill("solid", fgColor=severity_fill[sev])

    widths = [5, 22, 10, 8, 20, 24, 19, 19, 11, 14, 14, 9, 40, 11]
    from openpyxl.utils import get_column_letter
    for col, width in enumerate(widths, start=1):
        ws.column_dimensions[get_column_letter(col)].width = width
    ws.freeze_panes = ws.cell(row=header_row + 1, column=1)

    buffer = io.BytesIO()
    wb.save(buffer)
    return buffer.getvalue()


def _already_sent_daily_report(cur, user_id: int, day_label: str) -> bool:
    """True if this user already got the report for this day."""
    cur.execute(
        """SELECT 1 FROM notification_log
            WHERE sent_to_user_id = %s AND reason = 'daily_report'
              AND subject LIKE %s LIMIT 1""",
        (user_id, f"%{day_label}%"),
    )
    return cur.fetchone() is not None


def send_daily_breach_reports() -> dict:
    """Email the previous day's alert spreadsheet to admins and plant heads.

    Runs from the scheduler; only acts once the local clock is past
    DAILY_REPORT_HOUR, and records a notification_log row per send so it never
    repeats a day. Safe to call often.
    """
    if not DAILY_REPORT_ENABLED:
        return {"skipped": "disabled"}

    now_local = datetime.now()
    if now_local.hour < DAILY_REPORT_HOUR:
        return {"skipped": "before report hour"}

    # The previous calendar day, in the server's local zone.
    today_local = now_local.replace(hour=0, minute=0, second=0, microsecond=0)
    day_start = today_local - timedelta(days=1)
    day_end = today_local
    day_label = day_start.strftime("%Y-%m-%d")

    # Recipients: every active Super Admin (all plants) + every plant head
    # (their own plant only).
    with db_cursor() as cur:
        cur.execute(
            """SELECT u.user_id, u.full_name, u.email, r.role_name, u.plant_id
                 FROM users_master u
                 JOIN role_master r ON r.role_id = u.role_id
                WHERE u.is_active AND u.email IS NOT NULL AND u.email <> ''
                  AND r.role_name IN ('superadmin', 'admin')"""
        )
        superadmins = [dict(x) for x in cur.fetchall()]

        cur.execute(
            """SELECT DISTINCT p.plant_id, p.plant_code, p.plant_name,
                      u.user_id, u.full_name, u.email
                 FROM plant_master p
                 JOIN users_master u ON u.user_id = p.plant_head_user_id
                WHERE u.is_active AND u.email IS NOT NULL AND u.email <> ''"""
        )
        plant_heads = [dict(x) for x in cur.fetchall()]

    sent = 0

    # Super Admins: one workbook covering all plants.
    if superadmins:
        with db_cursor() as cur:
            all_alerts = _fetch_report_alerts(cur, day_start, day_end, None)
        for admin in superadmins:
            with db_cursor(commit=True) as cur:
                if _already_sent_daily_report(cur, admin["user_id"], day_label):
                    continue
            xlsx = _build_breach_workbook(
                all_alerts, "Baldota daily breach report - All plants", day_label)
            fname = f"breach-report-all-plants-{day_label}.xlsx"
            if _deliver_daily_report(admin, all_alerts, xlsx, fname, day_label, "All plants"):
                sent += 1

    # Plant Heads: their own plant only.
    for head in plant_heads:
        with db_cursor(commit=True) as cur:
            if _already_sent_daily_report(cur, head["user_id"], day_label):
                continue
        with db_cursor() as cur:
            plant_alerts = _fetch_report_alerts(cur, day_start, day_end, head["plant_id"])
        xlsx = _build_breach_workbook(
            plant_alerts,
            f"Baldota daily breach report - {head['plant_code']}", day_label)
        fname = f"breach-report-{head['plant_code']}-{day_label}.xlsx"
        if _deliver_daily_report(head, plant_alerts, xlsx, fname, day_label,
                                 head["plant_name"]):
            sent += 1

    if sent:
        logger.info("Daily breach report: sent %s workbook(s) for %s", sent, day_label)
    return {"reports_sent": sent, "day": day_label}


def _deliver_daily_report(person: dict, alerts: List[dict], xlsx: bytes,
                          filename: str, day_label: str, scope_label: str) -> bool:
    """Send one report workbook and log it. Returns True on success."""
    subject = f"Daily breach report ({scope_label}) - {day_label}"
    crit = sum(1 for a in alerts if (a.get("severity_level") or "") == "critical")
    high = sum(1 for a in alerts if (a.get("severity_level") or "") == "high")
    text = (
        f"Attached is the breach report for {scope_label} on {day_label}.\n\n"
        f"Total alerts : {len(alerts)}\n"
        f"Critical     : {crit}\n"
        f"High         : {high}\n\n"
        f"Open {SITE_BASE_URL} for the live feed and to acknowledge alerts."
    )
    try:
        send_alert_email(
            person["email"], subject, text,
            attachments=[(filename, xlsx,
                          "vnd.openxmlformats-officedocument.spreadsheetml.sheet")],
        )
    except Exception as exc:
        logger.warning("Daily report to %s failed: %s", person["email"], exc)
        return False

    with db_cursor(commit=True) as cur:
        cur.execute(
            """INSERT INTO notification_log
                 (alert_id, sent_to_user_id, recipient_email, status, subject,
                  reason, is_digest, sent_at)
               VALUES (NULL,%s,%s,'sent',%s,'daily_report',TRUE,NOW())""",
            (person["user_id"], person["email"], subject[:300]),
        )
    return True


# ==========================================================
# DAILY CAMERA-TAMPERING SUMMARY
# ----------------------------------------------------------
# One email a day listing every camera found tampered so far TODAY. Separate
# from the Excel breach report but reuses the same send hour (DAILY_REPORT_HOUR)
# and the same recipient rule: Super Admins see all plants, each Plant Head sees
# their own. Per-camera immediate alerts are handled by ordinary ingestion (one
# per camera per day via the CAMERA_TAMPER day-long dedup window); this job is
# the once-a-day roll-up.
# ==========================================================

def _fetch_tampered_cameras(cur, day_start, day_end, plant_id: Optional[int]):
    """Cameras with a CAMERA_TAMPER alert opened in [day_start, day_end)."""
    where = ["t.code = 'CAMERA_TAMPER'", "a.detected_at >= %s", "a.detected_at < %s"]
    params: list = [day_start, day_end]
    if plant_id:
        where.append("a.plant_id = %s")
        params.append(plant_id)
    cur.execute(
        f"""SELECT c.camera_name, c.camera_code, p.plant_code, p.plant_name,
                   a.detected_at,
                   a.detection_metadata->>'tamper_label' AS tamper_label
              FROM alert_log a
              JOIN alert_type_master t ON t.alert_type_id = a.alert_type_id
              JOIN camera_master c ON c.camera_id = a.camera_id
              JOIN plant_master  p ON p.plant_id  = a.plant_id
             WHERE {' AND '.join(where)}
             ORDER BY p.plant_code, c.camera_name""",
        params,
    )
    return [dict(r) for r in cur.fetchall()]


def _already_sent_tamper_summary(cur, user_id: int, day_label: str) -> bool:
    cur.execute(
        """SELECT 1 FROM notification_log
            WHERE sent_to_user_id = %s AND reason = 'tamper_summary'
              AND subject LIKE %s LIMIT 1""",
        (user_id, f"%{day_label}%"),
    )
    return cur.fetchone() is not None


def _build_tamper_summary_text(cameras: List[dict], scope_label: str, day_label: str) -> str:
    if not cameras:
        return (f"No camera tampering was detected for {scope_label} on {day_label}.\n\n"
                f"Open {SITE_BASE_URL} for the live feed.")
    lines = [f"{len(cameras)} camera(s) reported as tampered for {scope_label} "
             f"on {day_label}:", ""]
    for c in cameras:
        when = c["detected_at"].strftime("%H:%M") if c.get("detected_at") else "-"
        name = c.get("camera_name") or c.get("camera_code") or "camera"
        reason = c.get("tamper_label") or "tampered"
        lines.append(f"  - [{c.get('plant_code','')}] {name}: {reason} (first seen {when})")
    lines += ["", f"Open {SITE_BASE_URL} to review and acknowledge."]
    return "\n".join(lines)


def _send_one_tamper_summary(person: dict, cameras: List[dict],
                             scope_label: str, day_label: str) -> bool:
    subject = f"Daily camera tampering summary ({scope_label}) - {day_label}"
    text = _build_tamper_summary_text(cameras, scope_label, day_label)
    try:
        send_alert_email(person["email"], subject, text)
    except Exception as exc:
        logger.warning("Tamper summary to %s failed: %s", person["email"], exc)
        return False
    with db_cursor(commit=True) as cur:
        cur.execute(
            """INSERT INTO notification_log
                 (alert_id, sent_to_user_id, recipient_email, status, subject,
                  reason, is_digest, sent_at)
               VALUES (NULL,%s,%s,'sent',%s,'tamper_summary',TRUE,NOW())""",
            (person["user_id"], person["email"], subject[:300]),
        )
    return True


def send_daily_tamper_summary() -> dict:
    """Once-a-day email of every camera tampered TODAY. Safe to call often."""
    if not DAILY_REPORT_ENABLED:
        return {"skipped": "disabled"}
    now_local = datetime.now()
    if now_local.hour < DAILY_REPORT_HOUR:
        return {"skipped": "before report hour"}

    # "Which cameras are tampered in the middle of the day" -> today's window.
    day_start = now_local.replace(hour=0, minute=0, second=0, microsecond=0)
    day_end = day_start + timedelta(days=1)
    day_label = day_start.strftime("%Y-%m-%d")

    with db_cursor() as cur:
        cur.execute(
            """SELECT u.user_id, u.full_name, u.email
                 FROM users_master u
                 JOIN role_master r ON r.role_id = u.role_id
                WHERE u.is_active AND u.email IS NOT NULL AND u.email <> ''
                  AND r.role_name IN ('superadmin', 'admin')"""
        )
        superadmins = [dict(x) for x in cur.fetchall()]
        cur.execute(
            """SELECT DISTINCT p.plant_id, p.plant_code, p.plant_name,
                      u.user_id, u.full_name, u.email
                 FROM plant_master p
                 JOIN users_master u ON u.user_id = p.plant_head_user_id
                WHERE u.is_active AND u.email IS NOT NULL AND u.email <> ''"""
        )
        plant_heads = [dict(x) for x in cur.fetchall()]

    sent = 0

    # Super Admins: all plants in one summary.
    if superadmins:
        with db_cursor() as cur:
            all_cams = _fetch_tampered_cameras(cur, day_start, day_end, None)
        for admin in superadmins:
            with db_cursor(commit=True) as cur:
                if _already_sent_tamper_summary(cur, admin["user_id"], day_label):
                    continue
            if _send_one_tamper_summary(admin, all_cams, "All plants", day_label):
                sent += 1

    # Plant Heads: their own plant only.
    for head in plant_heads:
        with db_cursor(commit=True) as cur:
            if _already_sent_tamper_summary(cur, head["user_id"], day_label):
                continue
        with db_cursor() as cur:
            cams = _fetch_tampered_cameras(cur, day_start, day_end, head["plant_id"])
        if _send_one_tamper_summary(head, cams, head["plant_name"], day_label):
            sent += 1

    if sent:
        logger.info("Daily tamper summary: sent %s email(s) for %s", sent, day_label)
    return {"tamper_summaries_sent": sent, "day": day_label}


# ==========================================================
# BACKGROUND SCHEDULER
# ----------------------------------------------------------
# A single asyncio loop replaces Celery + Redis. Each job runs in a worker
# thread (via run_in_executor) because they are all blocking psycopg2 / SMTP /
# socket calls, and running them directly on the event loop would stall every
# HTTP request while they worked.
#
# Job cadence is tracked per job, so a slow sweep cannot delay the others.
# ==========================================================

import asyncio

_scheduler_task = None

# job name -> (interval seconds, callable)
SCHEDULED_JOBS = {
    # Close incidents whose detections have stopped, so the next detection is
    # treated as a new occurrence and alerts again.
    "close_stale_incidents": (60, close_stale_incidents),
    # Chase still-open critical incidents (fire, smoke).
    "renotify_open_incidents": (60, renotify_open_incidents),
    # Poll every active camera's RTSP port.
    "sweep_camera_health": (CAMERA_HEALTH_INTERVAL_SECONDS, sweep_camera_health),
    # Recover emails that failed to send.
    "retry_failed_notifications": (600, retry_failed_notifications),
    # Periodic summaries for people who opted out of real-time low-severity mail.
    "send_digests": (3600, send_digests),
    # Once-a-day Excel breach report to admins and plant heads. Checked every
    # 15 minutes; the job itself no-ops until past DAILY_REPORT_HOUR and only
    # sends one workbook per day.
    "send_daily_breach_reports": (900, send_daily_breach_reports),
    # Once-a-day camera-tampering summary (same hour as the breach report).
    "send_daily_tamper_summary": (900, send_daily_tamper_summary),
    # Housekeeping.
    "purge_old_health_logs": (86400, purge_old_health_logs),
    "purge_expired_sessions": (3600, purge_expired_sessions),
}


async def _scheduler_loop():
    """Run each scheduled job on its own interval."""
    loop = asyncio.get_running_loop()
    # Stagger the first run so startup does not fire every job at once.
    last_run = {name: time.monotonic() for name in SCHEDULED_JOBS}

    logger.info("Background scheduler started (%s jobs)", len(SCHEDULED_JOBS))
    while True:
        try:
            await asyncio.sleep(SCHEDULER_TICK_SECONDS)
            now = time.monotonic()
            for name, (interval, job) in SCHEDULED_JOBS.items():
                if now - last_run[name] < interval:
                    continue
                last_run[name] = now
                try:
                    # Blocking work goes to a thread so the event loop keeps
                    # serving requests.
                    await loop.run_in_executor(None, job)
                except Exception:
                    logger.exception("Scheduled job %s failed", name)
        except asyncio.CancelledError:
            logger.info("Background scheduler stopped")
            raise
        except Exception:
            logger.exception("Scheduler loop error")


# ==========================================================
# INTEGRATED WORKER LAUNCHER
# ----------------------------------------------------------
# detector.py and recorder.py run as child processes so their
# heavy dependencies (torch, ultralytics, OpenCV) are isolated
# from the web process. Each is launched once at startup, its
# stdout/stderr forwarded to the console with a prefix, and
# automatically restarted if it exits unexpectedly.
#
# Set ENABLE_DETECTOR=false or ENABLE_RECORDER=false in .env
# to disable a worker without changing any code (useful when
# the GPU box and the web server are separate machines).
# ==========================================================

ENABLE_DETECTOR = _env_bool("ENABLE_DETECTOR", True)
ENABLE_RECORDER_PROC = _env_bool("ENABLE_RECORDER", True)

# Delay before restarting a crashed worker (seconds).
WORKER_RESTART_DELAY = _env_int("WORKER_RESTART_DELAY", 10)

_worker_threads: list = []   # list of (threading.Thread, threading.Event) pairs


def _stream_worker_output(proc: subprocess.Popen,
                          prefix: str,
                          stop_event: "threading.Event"):
    """Read a child process's stderr in a tight loop and write it to stdout
    with a coloured prefix so logs from all three processes stay interleaved
    but distinguishable. Runs in a daemon thread."""
    try:
        for raw_line in iter(proc.stderr.readline, b""):
            if stop_event.is_set():
                break
            try:
                line = raw_line.decode("utf-8", errors="replace").rstrip()
            except Exception:
                line = repr(raw_line)
            print(f"{prefix} {line}", flush=True)
    except Exception:
        pass


def _run_worker_forever(script: str, label: str, stop_event: "threading.Event"):
    """Launch `python <script>` and restart it whenever it exits, until
    stop_event is set. Runs in a daemon thread so it dies with the main
    process without needing explicit cleanup.

    stdout from the child is inherited (goes straight to the console).
    stderr is captured and prefixed so it is easy to tell which process
    produced each line.
    """
    python_exe = sys.executable          # same interpreter that runs main.py
    script_path = os.path.join(BASE_DIR, script)

    while not stop_event.is_set():
        if not os.path.isfile(script_path):
            logger.warning("[%s] script not found at %s — worker disabled.", label, script_path)
            return

        logger.info("[%s] Starting worker: %s %s", label, python_exe, script_path)
        try:
            proc = subprocess.Popen(
                [python_exe, script_path],
                stdout=None,          # inherited → appears in the console
                stderr=subprocess.PIPE,
                cwd=BASE_DIR,
            )
        except Exception as exc:
            logger.error("[%s] Failed to launch: %s — retrying in %ds",
                         label, exc, WORKER_RESTART_DELAY)
            stop_event.wait(WORKER_RESTART_DELAY)
            continue

        # Forward stderr with a label prefix in a sibling daemon thread.
        log_thread = threading.Thread(
            target=_stream_worker_output,
            args=(proc, f"[{label}]", stop_event),
            daemon=True,
        )
        log_thread.start()

        # Wait for the process to finish.
        while not stop_event.is_set():
            try:
                proc.wait(timeout=2)
                break          # process exited
            except subprocess.TimeoutExpired:
                pass           # still running, loop

        # stop_event set → graceful shutdown: give the child 8s to exit cleanly.
        if stop_event.is_set():
            if proc.poll() is None:
                logger.info("[%s] Sending SIGTERM…", label)
                try:
                    proc.terminate()
                    proc.wait(timeout=8)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
            return

        exit_code = proc.poll()
        logger.warning("[%s] Worker exited (code %s) — restarting in %ds",
                       label, exit_code, WORKER_RESTART_DELAY)
        stop_event.wait(WORKER_RESTART_DELAY)


def _start_worker(script: str, label: str) -> "threading.Event":
    """Spawn the worker supervisor thread and return its stop event."""
    stop_event = threading.Event()
    t = threading.Thread(
        target=_run_worker_forever,
        args=(script, label, stop_event),
        name=f"worker-{label.lower()}",
        daemon=True,
    )
    t.start()
    _worker_threads.append((t, stop_event))
    return stop_event


def _stop_all_workers():
    """Signal every worker supervisor to stop and wait for clean exit."""
    for t, ev in _worker_threads:
        ev.set()
    for t, ev in _worker_threads:
        t.join(timeout=15)
    _worker_threads.clear()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Start-up and shut-down.

    Uses the lifespan protocol rather than the deprecated @app.on_event hooks.
    Launches detector.py and recorder.py as supervised child processes so a
    single  `python main.py`  starts the entire platform.
    """
    print("\n" + "=" * 70)
    print("  Baldota Enterprise AI Security Surveillance Platform")
    print("=" * 70)

    # 1. Make sure the database itself exists, then 2. create every table and
    # seed row. Both are idempotent, so this is the whole setup story on a new
    # machine: start the app and it configures itself.
    try:
        ensure_database()
        init_db()
        print(f"  Database  : {DB_NAME} on {DB_HOST}:{DB_PORT}  [ready]")
    except Exception as exc:
        # Fail loudly: without a database nothing else can work.
        print(f"\n  DATABASE STARTUP FAILED: {exc}\n")
        raise

    print(f"  Auth      : {AUTH_ADAPTER}"
          f"{' (BNest configured)' if bnest_is_configured() else ' (BNest not configured)'}")
    print(f"  Email     : {'SMTP ' + str(SMTP_HOST) if SMTP_HOST and not DISABLE_EMAIL else 'disabled - alerts logged to console'}")
    print(f"  Open      : {SITE_BASE_URL}")

    # --- Launch integrated workers ----------------------------------------
    # Give the web server 2 seconds to bind its port before the detector
    # tries to call /api/detection/config on loopback.
    await asyncio.sleep(2)

    if ENABLE_DETECTOR:
        _start_worker("detector.py", "DETECTOR")
        print("  Detector  : started (detector.py) — logs prefixed [DETECTOR]")
    else:
        print("  Detector  : disabled (ENABLE_DETECTOR=false in .env)")

    if ENABLE_RECORDER_PROC:
        _start_worker("recorder.py", "RECORDER")
        print("  Recorder  : started (recorder.py) — logs prefixed [RECORDER]")
    else:
        print("  Recorder  : disabled (ENABLE_RECORDER=false in .env)")

    print("=" * 70 + "\n")

    global _scheduler_task
    if ENABLE_SCHEDULER:
        _scheduler_task = asyncio.create_task(_scheduler_loop())

    # Start the network scanner — camera config needs it regardless of recording.
    global _network_scanner_task
    _network_scanner_task = asyncio.create_task(_network_scanner_loop())

    yield

    # --- Graceful shutdown -------------------------------------------------
    logger.info("Shutting down — stopping workers and background tasks...")

    _stop_all_workers()

    if _scheduler_task is not None:
        _scheduler_task.cancel()
        try:
            await _scheduler_task
        except asyncio.CancelledError:
            pass

    if _network_scanner_task is not None:
        _network_scanner_task.cancel()
        try:
            await _network_scanner_task
        except asyncio.CancelledError:
            pass

    logger.info("Shutdown complete.")


# ==========================================================
# FASTAPI APP
# ==========================================================

app = FastAPI(
    title="Baldota AI Security Surveillance Platform",
    description=(
        "Enterprise video-surveillance alerting. Receives alert events from an "
        "external AI detection service and routes them to the right people."
    ),
    version="1.0",
    lifespan=lifespan,
)

# Allowed browser origins come from .env. The frontend is served by this same
# app, so the default is deliberately empty rather than "*": a wildcard with
# credentials would let any site drive the API using a signed-in user's cookie.
CORS_ALLOW_ORIGINS = _env_list("CORS_ALLOW_ORIGINS", [])
if CORS_ALLOW_ORIGINS:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=CORS_ALLOW_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )


# ==========================================================
# REQUEST MODELS
# ==========================================================

class LoginRequest(BaseModel):
    employee_id: str = Field(..., max_length=64)
    password: str


class PlantIn(BaseModel):
    plant_code: str = Field(..., max_length=20)
    plant_name: str = Field(..., max_length=150)
    plant_type: str = "manufacturing"
    address: Optional[str] = ""
    plant_head_user_id: Optional[int] = None
    is_active: bool = True


class BrandIn(BaseModel):
    brand_name: str = Field(..., max_length=100)
    protocol_type: Optional[str] = ""
    stream_url_pattern: Optional[str] = ""
    default_port: int = 554
    auth_type: Optional[str] = ""
    notes: Optional[str] = ""


class CameraIn(BaseModel):
    camera_name: str = Field(..., max_length=150)
    camera_code: Optional[str] = ""
    # Optional on update so an edit does not have to resend the credential.
    rtsp_url: Optional[str] = Field(None, max_length=500)
    brand_id: Optional[int] = None
    plant_id: Optional[int] = None
    location_description: Optional[str] = ""
    status: str = "active"
    installed_date: Optional[str] = None


class UserIn(BaseModel):
    bnest_employee_id: str = Field(..., max_length=64)
    full_name: Optional[str] = ""
    # Optional: BNest fills name/email/department/phone on the user's first
    # login. An admin may set the email manually meanwhile so alerts can reach
    # someone who has not signed in yet.
    email: Optional[str] = Field("", max_length=254)
    role_id: int
    plant_id: Optional[int] = None
    department: Optional[str] = ""
    phone: Optional[str] = ""
    # Optional: leave blank so only BNest can authenticate this account.
    password: Optional[str] = None
    is_active: bool = True
    # Optional per-user feature overrides: {module: {can_view: bool, ...}}.
    # When present on an update, they replace this user's permission set.
    permissions: Optional[dict] = None


class AssignmentIn(BaseModel):
    camera_id: int
    user_id: int
    shift: Optional[str] = ""
    is_active: bool = True


class FeatureConfigIn(BaseModel):
    """One camera's configuration for one AI feature (the Live view toggle)."""
    is_enabled: bool = False
    # A list of [x, y] points normalised to 0..1. None/empty means the whole
    # frame. For the theft feature this is the four corners of the guard box.
    roi_polygon: Optional[list] = None
    # Optional per-camera confidence override (0..1). None uses the default.
    min_confidence: Optional[float] = None
    # Optional per-camera tunables (crowd size, dwell seconds, sensitivity...).
    params: Optional[dict] = None


class AlertTypeIn(BaseModel):
    code: str = Field(..., max_length=40)
    alert_type_name: str = Field(..., max_length=150)
    severity_level: str = "medium"
    description: Optional[str] = ""
    is_active: bool = True
    dedup_window_seconds: Optional[int] = None
    auto_close_seconds: Optional[int] = None
    renotify_after_seconds: Optional[int] = None


class PlateColorIn(BaseModel):
    """One row of the plate-colour master: a colour and the direction message the
    external display scrolls when that colour plate is detected."""
    color_code: str = Field(..., max_length=40)
    color_name: str = Field(..., max_length=120)
    direction_text: Optional[str] = Field("", max_length=500)
    hex_color: str = Field("#888888", max_length=20)
    is_active: bool = True


class AcknowledgeIn(BaseModel):
    status: str = "acknowledged"
    note: Optional[str] = ""


class PreferenceIn(BaseModel):
    email_enabled: bool = True
    realtime_min_severity: str = "low"
    digest_enabled: bool = False
    digest_interval_hours: int = 24
    digest_min_severity: str = "low"


class DetectionIn(BaseModel):
    """The contract the external AI detection service posts against.

    Deliberately permissive about how a camera and alert type are identified
    (numeric id or stable code) so the detection service can use whichever it
    already holds.
    """

    camera_id: Optional[int] = None
    camera_code: Optional[str] = Field(None, max_length=60)
    alert_type_code: Optional[str] = Field(None, max_length=40)
    alert_type_id: Optional[int] = None

    detected_at: Optional[str] = None
    confidence_score: Optional[float] = None
    snapshot_url: Optional[str] = Field(None, max_length=1000)
    video_clip_url: Optional[str] = Field(None, max_length=1000)

    # Supplying a tracker id makes "one alert per truck" exact: two trucks in one
    # frame stay two incidents instead of collapsing into one.
    external_object_id: Optional[str] = Field(None, max_length=100)
    # A caller-generated id that makes a retried POST idempotent.
    external_event_id: Optional[str] = Field(None, max_length=100)
    detection_metadata: Optional[dict] = None

    @model_validator(mode="after")
    def _require_identifiers(self):
        """Reject a structurally invalid payload synchronously, with 422.

        Ingestion is otherwise asynchronous, so without this a caller that omits
        the camera or the alert type would receive 202 "accepted" and never learn
        its detections were being discarded. Structure is checked here because it
        costs nothing; an unknown camera CODE still fails later in the background
        task, since resolving it needs a database lookup that does not belong on
        the hot path (it is logged as a warning there).
        """
        if self.camera_id in (None, "") and not (self.camera_code or "").strip():
            raise ValueError("Provide either camera_id or camera_code to identify the camera.")
        if self.alert_type_id in (None, "") and not (self.alert_type_code or "").strip():
            raise ValueError("Provide either alert_type_code or alert_type_id.")
        return self


class DetectionBatchIn(BaseModel):
    """Several detections in one call, for edge boxes that buffer."""

    detections: List[DetectionIn] = Field(..., min_length=1)


class RecordingStartIn(BaseModel):
    """Body for POST /api/recordings/{camera_id}/start"""
    retention_days: int = Field(30, ge=1, le=3650)
    segment_minutes: int = Field(60, ge=1, le=360)
    storage_path: Optional[str] = None


class BulkRecordingIn(BaseModel):
    """Body for POST /api/recordings/bulk"""
    camera_ids: List[int] = Field(..., min_length=1)
    action: str = Field(..., pattern="^(start|stop)$")
    retention_days: int = Field(30, ge=1, le=3650)
    segment_minutes: int = Field(60, ge=1, le=360)


class AssignIpIn(BaseModel):
    """Body for POST /api/network/assign-ip"""
    device_id: int
    new_ip: str = Field(..., max_length=15)
    username: Optional[str] = Field(None, max_length=64)
    password: Optional[str] = Field(None, max_length=128)
    switch_port: Optional[int] = Field(None, ge=1, le=256)
    connection_type: str = Field("poe", pattern="^(poe|non_poe|unknown)$")


class DirectDeviceUpdateIn(BaseModel):
    """Body for PUT /api/network/devices/{id}"""
    switch_port: Optional[int] = Field(None, ge=1, le=256)
    connection_type: Optional[str] = None
    notes: Optional[str] = None
    onvif_username: Optional[str] = None
    onvif_password: Optional[str] = None


class AddDirectCameraIn(BaseModel):
    """Body for POST /api/network/devices/{id}/add-camera — creates the camera_master row.

    rtsp_url is optional: when omitted the backend auto-detects it via ONVIF
    GetStreamUri (using stored or supplied credentials), then falls back to a
    brand-pattern URL, so the user never has to type a stream address manually.
    """
    camera_name: str = Field(..., max_length=150)
    rtsp_url: Optional[str] = Field(None, max_length=500)   # optional — auto-detected if blank
    brand_id: Optional[int] = None
    plant_id: int
    location_description: Optional[str] = ""
    username: Optional[str] = None
    password: Optional[str] = None


def _validate_choice(value: str, allowed, field: str) -> str:
    """Reject a value outside the permitted set with a helpful message."""
    if value not in allowed:
        raise HTTPException(
            status_code=400,
            detail=f"{field} must be one of: {', '.join(allowed)}.",
        )
    return value


# ==========================================================
# 1. AUTHENTICATION ENDPOINTS
# ==========================================================

@app.post("/api/auth/login")
def login(payload: LoginRequest, request: Request, response: Response):
    """Sign in with a BNest employee ID and password."""
    user_id, error = authenticate_employee(payload.employee_id, payload.password)

    if user_id is None:
        logger.info("Failed login attempt for %s", payload.employee_id)
        raise HTTPException(status_code=401, detail=error or "Invalid employee ID or password.")

    with db_cursor(commit=True) as cur:
        token = create_session(cur, user_id, client_ip(request))
        user = load_user(cur, user_id)

    # HttpOnly so injected JavaScript cannot read it; SameSite=Lax blocks the
    # cookie on cross-site POSTs, which is our CSRF defence for this API.
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_HOURS * 3600,
        httponly=True,
        samesite="lax",
        secure=SESSION_COOKIE_SECURE,
        path="/",
    )

    record_action(user, "LOGIN", "auth", user.get("plant_id"),
                  {"employee_id": user["bnest_employee_id"]}, request)
    return {"status": "success", "user": json_safe(user)}


@app.post("/api/auth/logout")
def logout(request: Request, response: Response, user: dict = Depends(current_user)):
    """End the session and clear the cookie."""
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if token:
        with db_cursor(commit=True) as cur:
            cur.execute(
                "DELETE FROM user_session WHERE token_hash = %s",
                (hash_session_token(token),),
            )
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    record_action(user, "LOGOUT", "auth", user.get("plant_id"), None, request)
    return {"status": "success"}


@app.get("/api/auth/me")
def whoami(user: dict = Depends(current_user)):
    """The signed-in user, their role, plant scope and module permissions.

    The frontend uses `permissions` to decide which controls to draw. That is a
    convenience only: every endpoint re-checks server-side, so hiding a button is
    never the thing protecting a record.
    """
    return json_safe(user)


@app.get("/api/auth/notification-preference")
def get_my_preference(user: dict = Depends(current_user)):
    with db_cursor(commit=True) as cur:
        cur.execute(
            """INSERT INTO notification_preference (user_id) VALUES (%s)
               ON CONFLICT (user_id) DO NOTHING""",
            (user["user_id"],),
        )
        cur.execute(
            "SELECT * FROM notification_preference WHERE user_id = %s", (user["user_id"],)
        )
        return json_safe(dict(cur.fetchone()))


@app.put("/api/auth/notification-preference")
def update_my_preference(
    payload: PreferenceIn, request: Request, user: dict = Depends(current_user)
):
    """Update the signed-in user's own notification policy."""
    _validate_choice(payload.realtime_min_severity, SEVERITIES, "realtime_min_severity")
    _validate_choice(payload.digest_min_severity, SEVERITIES, "digest_min_severity")
    hours = max(1, min(168, payload.digest_interval_hours or 24))

    with db_cursor(commit=True) as cur:
        cur.execute(
            """INSERT INTO notification_preference
                 (user_id, email_enabled, realtime_min_severity,
                  digest_enabled, digest_interval_hours, digest_min_severity)
               VALUES (%s,%s,%s,%s,%s,%s)
               ON CONFLICT (user_id) DO UPDATE SET
                 email_enabled = EXCLUDED.email_enabled,
                 realtime_min_severity = EXCLUDED.realtime_min_severity,
                 digest_enabled = EXCLUDED.digest_enabled,
                 digest_interval_hours = EXCLUDED.digest_interval_hours,
                 digest_min_severity = EXCLUDED.digest_min_severity
               RETURNING *""",
            (
                user["user_id"], payload.email_enabled, payload.realtime_min_severity,
                payload.digest_enabled, hours, payload.digest_min_severity,
            ),
        )
        row = dict(cur.fetchone())

    record_action(user, "UPDATE_NOTIFICATION_PREFERENCE", "users",
                  user.get("plant_id"), payload.model_dump(), request)
    return json_safe(row)


# ----------------------------------------------------------
# Admin: read / write another user's notification preference
# ----------------------------------------------------------

def _load_target_user(cur, target_user_id: int, actor: dict) -> dict:
    """Fetch the target user and verify the actor is permitted to manage them.

    Rules:
      • Super Admin / Admin may manage any user.
      • Plant Head / Plant IT may only manage users in their own plant.
      • Security staff and unrecognised roles are not allowed.
    Returns the target user row as a dict, or raises HTTPException.
    """
    cur.execute(
        """SELECT u.user_id, u.plant_id, u.is_active,
                  r.role_name AS target_role_name,
                  p.plant_code
             FROM users_master u
             LEFT JOIN role_master  r ON r.role_id  = u.role_id
             LEFT JOIN plant_master p ON p.plant_id = u.plant_id
            WHERE u.user_id = %s""",
        (target_user_id,),
    )
    target = cur.fetchone()
    if target is None:
        raise HTTPException(status_code=404, detail="User not found.")

    actor_role = actor.get("role_name")
    allowed_manager_roles = ("superadmin", "admin", "planthead", "plantit")
    if actor_role not in allowed_manager_roles:
        raise HTTPException(
            status_code=403,
            detail="Your role does not allow managing other users' notification preferences.",
        )

    # Plant-scoped roles can only manage users within their own plant.
    if actor_role in ("planthead", "plantit"):
        if target["plant_id"] != actor.get("plant_id"):
            raise HTTPException(
                status_code=403,
                detail="You can only manage notification preferences for users in your own plant.",
            )

    return dict(target)


@app.get("/api/users/{target_user_id}/notification-preference")
def get_user_preference(
    target_user_id: int,
    user: dict = Depends(current_user),
):
    """Return the notification preference for any user the actor is allowed to manage.

    Super Admin / Admin: any user.
    Plant Head / Plant IT: users within their own plant only.
    """
    with db_cursor(commit=True) as cur:
        # Permission check — raises 403/404 if not allowed.
        _load_target_user(cur, target_user_id, user)

        # Ensure a row exists (same upsert pattern as the self-service endpoint).
        cur.execute(
            """INSERT INTO notification_preference (user_id) VALUES (%s)
               ON CONFLICT (user_id) DO NOTHING""",
            (target_user_id,),
        )
        cur.execute(
            "SELECT * FROM notification_preference WHERE user_id = %s",
            (target_user_id,),
        )
        return json_safe(dict(cur.fetchone()))


@app.put("/api/users/{target_user_id}/notification-preference")
def update_user_preference(
    target_user_id: int,
    payload: PreferenceIn,
    request: Request,
    user: dict = Depends(current_user),
):
    """Update the notification preference for any user the actor is allowed to manage.

    Super Admin / Admin: any user.
    Plant Head / Plant IT: users within their own plant only.
    """
    _validate_choice(payload.realtime_min_severity, SEVERITIES, "realtime_min_severity")
    _validate_choice(payload.digest_min_severity, SEVERITIES, "digest_min_severity")
    hours = max(1, min(168, payload.digest_interval_hours or 24))

    with db_cursor(commit=True) as cur:
        target = _load_target_user(cur, target_user_id, user)

        cur.execute(
            """INSERT INTO notification_preference
                 (user_id, email_enabled, realtime_min_severity,
                  digest_enabled, digest_interval_hours, digest_min_severity)
               VALUES (%s,%s,%s,%s,%s,%s)
               ON CONFLICT (user_id) DO UPDATE SET
                 email_enabled = EXCLUDED.email_enabled,
                 realtime_min_severity = EXCLUDED.realtime_min_severity,
                 digest_enabled = EXCLUDED.digest_enabled,
                 digest_interval_hours = EXCLUDED.digest_interval_hours,
                 digest_min_severity = EXCLUDED.digest_min_severity
               RETURNING *""",
            (
                target_user_id,
                payload.email_enabled,
                payload.realtime_min_severity,
                payload.digest_enabled,
                hours,
                payload.digest_min_severity,
            ),
        )
        row = dict(cur.fetchone())

    record_action(
        user, "UPDATE_USER_NOTIFICATION_PREFERENCE", "users",
        target.get("plant_id"),
        {"target_user_id": target_user_id, **payload.model_dump()},
        request,
    )
    return json_safe(row)


# ==========================================================
# 2. ROLES AND PERMISSIONS
# ==========================================================

@app.get("/api/roles")
def list_roles(user: dict = Depends(current_user)):
    """The role catalog, with each role's permission matrix."""
    with db_cursor() as cur:
        cur.execute("SELECT role_id, role_name, description FROM role_master ORDER BY role_id")
        roles = [dict(row) for row in cur.fetchall()]
        cur.execute(
            """SELECT permission_id, role_id, module_name, can_view, can_edit,
                      can_delete, can_acknowledge_alert, can_export
                 FROM role_permission ORDER BY role_id, module_name"""
        )
        permissions = [dict(row) for row in cur.fetchall()]

    by_role = {}
    for perm in permissions:
        by_role.setdefault(perm["role_id"], []).append(perm)
    for role in roles:
        role["permissions"] = by_role.get(role["role_id"], [])
    return json_safe(roles)


@app.put("/api/role-permissions/{permission_id}")
def update_role_permission(
    permission_id: int,
    payload: dict = Body(...),
    request: Request = None,
    user: dict = Depends(current_user),
):
    """Edit the permission matrix. Super Admin only.

    Being able to edit this table is equivalent to being able to grant yourself
    anything, so it is deliberately not delegated below Admin level.
    """
    require_global_admin(user)

    flags = ["can_view", "can_edit", "can_delete", "can_acknowledge_alert", "can_export"]
    updates = {k: bool(v) for k, v in payload.items() if k in flags}
    if not updates:
        raise HTTPException(status_code=400, detail=f"Provide at least one of: {', '.join(flags)}.")

    set_sql = ", ".join(f"{k} = %s" for k in updates)
    with db_cursor(commit=True) as cur:
        cur.execute(
            f"UPDATE role_permission SET {set_sql} WHERE permission_id = %s RETURNING *",
            list(updates.values()) + [permission_id],
        )
        row = cur.fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Permission row not found.")
        row = dict(row)

    record_action(user, "UPDATE_ROLE_PERMISSION", "users", None,
                  {"permission_id": permission_id, **updates}, request)
    return json_safe(row)


# ==========================================================
# 3. PLANTS
# ==========================================================

@app.get("/api/plants")
def list_plants(user: dict = Depends(current_user)):
    """Plants this user may see, with camera counts."""
    require_permission(user, "plants", "can_view")
    scope_sql, params = plant_scope_sql(user, "p.plant_id")

    with db_cursor() as cur:
        cur.execute(
            f"""SELECT p.*, u.full_name AS plant_head_name, u.email AS plant_head_email,
                       (SELECT COUNT(*) FROM camera_master c
                         WHERE c.plant_id = p.plant_id AND c.deleted_at IS NULL) AS camera_count
                  FROM plant_master p
                  LEFT JOIN users_master u ON u.user_id = p.plant_head_user_id
                 WHERE {scope_sql}
                 ORDER BY p.plant_code""",
            params,
        )
        return rows_to_json(cur.fetchall())


@app.post("/api/plants")
def create_plant(payload: PlantIn, request: Request, user: dict = Depends(current_user)):
    # Creating a whole new plant is a global act, not a plant-scoped one, so it
    # stays restricted to the global admins (Super Admin / Admin) even though
    # Plant Head/IT can edit their own plant.
    require_global_admin(user)
    _validate_choice(payload.plant_type, PLANT_TYPES, "plant_type")
    code = payload.plant_code.strip().upper()

    with db_cursor(commit=True) as cur:
        cur.execute("SELECT 1 FROM plant_master WHERE plant_code = %s", (code,))
        if cur.fetchone():
            raise HTTPException(status_code=400, detail=f"Plant code {code!r} already exists.")
        cur.execute(
            """INSERT INTO plant_master
                 (plant_code, plant_name, plant_type, address, plant_head_user_id, is_active)
               VALUES (%s,%s,%s,%s,%s,%s) RETURNING *""",
            (code, payload.plant_name.strip(), payload.plant_type,
             (payload.address or "").strip(), payload.plant_head_user_id, payload.is_active),
        )
        row = dict(cur.fetchone())

    record_action(user, "CREATE_PLANT", "plants", row["plant_id"], {"plant_code": code}, request)
    return json_safe(row)


@app.put("/api/plants/{plant_id}")
def update_plant(
    plant_id: int, payload: PlantIn, request: Request, user: dict = Depends(current_user)
):
    require_permission(user, "plants", "can_edit")
    # A Plant Head with edit rights must not be able to rename another plant.
    if not is_global_admin(user) and user.get("plant_id") != plant_id:
        raise HTTPException(status_code=403, detail="You can only modify your own plant.")
    _validate_choice(payload.plant_type, PLANT_TYPES, "plant_type")

    with db_cursor(commit=True) as cur:
        cur.execute(
            """UPDATE plant_master
                  SET plant_code=%s, plant_name=%s, plant_type=%s, address=%s,
                      plant_head_user_id=%s, is_active=%s
                WHERE plant_id=%s RETURNING *""",
            (payload.plant_code.strip().upper(), payload.plant_name.strip(),
             payload.plant_type, (payload.address or "").strip(),
             payload.plant_head_user_id, payload.is_active, plant_id),
        )
        row = cur.fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Plant not found.")
        row = dict(row)

    record_action(user, "UPDATE_PLANT", "plants", plant_id,
                  {"plant_code": row["plant_code"]}, request)
    return json_safe(row)


# ==========================================================
# 5. CAMERA BRANDS
# ==========================================================

@app.get("/api/camera-brands")
def list_brands(user: dict = Depends(current_user)):
    """Brand catalog. Shared across plants, so not plant-scoped."""
    require_permission(user, "cameras", "can_view")
    with db_cursor() as cur:
        cur.execute(
            """SELECT b.*,
                      (SELECT COUNT(*) FROM camera_master c
                        WHERE c.brand_id = b.brand_id AND c.deleted_at IS NULL) AS camera_count
                 FROM camera_brand_master b ORDER BY b.brand_name"""
        )
        return rows_to_json(cur.fetchall())


@app.post("/api/camera-brands")
def create_brand(payload: BrandIn, request: Request, user: dict = Depends(current_user)):
    # The brand catalog is shared across all plants, so adding to it is a global
    # act reserved for the global admins (Super Admin / Admin), not something a
    # single plant configures.
    require_global_admin(user)
    with db_cursor(commit=True) as cur:
        cur.execute(
            "SELECT 1 FROM camera_brand_master WHERE LOWER(brand_name) = LOWER(%s)",
            (payload.brand_name.strip(),),
        )
        if cur.fetchone():
            raise HTTPException(status_code=400, detail="That brand already exists.")
        cur.execute(
            """INSERT INTO camera_brand_master
                 (brand_name, protocol_type, stream_url_pattern, default_port, auth_type, notes)
               VALUES (%s,%s,%s,%s,%s,%s) RETURNING *""",
            (payload.brand_name.strip(), (payload.protocol_type or "").strip(),
             (payload.stream_url_pattern or "").strip(), payload.default_port,
             (payload.auth_type or "").strip(), (payload.notes or "").strip()),
        )
        row = dict(cur.fetchone())

    record_action(user, "CREATE_CAMERA_BRAND", "cameras", None,
                  {"brand_name": row["brand_name"]}, request)
    return json_safe(row)


# ==========================================================
# 6. CAMERAS
# ----------------------------------------------------------
# rtsp_url embeds the camera's own username and password. It is never returned
# by the list endpoint -- only a masked form is -- so every role that can view
# cameras does not thereby get every camera credential. The real URL is behind a
# separate Super Admin endpoint that writes an audit entry.
# ==========================================================

def mask_rtsp(url: str) -> str:
    """Show the stream location without the embedded credentials."""
    url = url or ""
    if "@" not in url:
        return url
    scheme, _, remainder = url.partition("://")
    _, _, host_part = remainder.partition("@")
    return f"{scheme}://***:***@{host_part}" if host_part else "***"


@app.get("/api/cameras")
def list_cameras(
    plant_id: Optional[int] = None,
    camera_status: Optional[str] = Query(None, alias="status"),
    stream_status: Optional[str] = None,
    search: Optional[str] = None,
    user: dict = Depends(current_user),
):
    require_permission(user, "cameras", "can_view")
    scope_sql, params = camera_scope_sql(user, "c.camera_id")

    where = [scope_sql, "c.deleted_at IS NULL"]
    if plant_id:
        where.append("c.plant_id = %s")
        params.append(plant_id)
    if camera_status:
        where.append("c.status = %s")
        params.append(camera_status)
    if stream_status:
        where.append("c.last_stream_status = %s")
        params.append(stream_status)
    if search:
        # ILIKE with a bound parameter: the search text never becomes SQL.
        where.append("(c.camera_name ILIKE %s OR c.location_description ILIKE %s OR c.camera_code ILIKE %s)")
        needle = f"%{search.strip()}%"
        params += [needle, needle, needle]

    with db_cursor() as cur:
        cur.execute(
            f"""SELECT c.camera_id, c.camera_name, c.camera_code, c.rtsp_url,
                       c.brand_id, c.plant_id, c.location_description,
                       c.status, c.installed_date, c.last_stream_status,
                       c.last_checked_at, c.last_online_at, c.created_at,
                       p.plant_code, p.plant_name, b.brand_name,
                       (SELECT COUNT(*) FROM camera_security_assignment a
                         WHERE a.camera_id = c.camera_id AND a.is_active) AS assigned_guard_count,
                       (SELECT COALESCE(array_agg(fc.feature_code ORDER BY fc.feature_code), '{{}}')
                          FROM camera_feature_config fc
                         WHERE fc.camera_id = c.camera_id AND fc.is_enabled) AS enabled_features
                  FROM camera_master c
                  JOIN plant_master p ON p.plant_id = c.plant_id
                  LEFT JOIN camera_brand_master b ON b.brand_id = c.brand_id
                 WHERE {' AND '.join(where)}
                 ORDER BY p.plant_code, c.camera_name""",
            params,
        )
        cameras = []
        for row in cur.fetchall():
            camera = dict(row)
            # Replace the credential with a masked form before it leaves.
            camera["rtsp_url_masked"] = mask_rtsp(camera.pop("rtsp_url", ""))
            cameras.append(json_safe(camera))
        return cameras


@app.get("/api/cameras/{camera_id}/stream-url")
def get_camera_stream_url(
    camera_id: int, request: Request, user: dict = Depends(current_user)
):
    """Reveal the full RTSP URL including credentials. Super Admin / Admin only.

    On its own audited endpoint so the credential never rides along in ordinary
    camera listings.
    """
    require_global_admin(user)
    with db_cursor() as cur:
        cur.execute(
            "SELECT camera_id, plant_id, rtsp_url FROM camera_master "
            "WHERE camera_id = %s AND deleted_at IS NULL",
            (camera_id,),
        )
        row = cur.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Camera not found.")

    record_action(user, "VIEW_CAMERA_CREDENTIALS", "cameras", row["plant_id"],
                  {"camera_id": camera_id}, request)
    return {"camera_id": camera_id, "rtsp_url": row["rtsp_url"]}


# ----------------------------------------------------------
# LIVE VIEW  (on-demand RTSP -> MJPEG)
# ----------------------------------------------------------
# A browser cannot play RTSP directly, and this backend deliberately does not
# keep any stream open. So live view is on-demand: ffmpeg is launched only when
# someone opens a camera, transcodes that one feed to a stream of JPEG frames,
# and is killed the moment the browser disconnects. The camera credential in the
# RTSP URL is handed to ffmpeg only -- it is never sent to the browser, which
# receives nothing but the video frames.

MJPEG_BOUNDARY = "frame"


def _resolve_ffmpeg() -> Optional[str]:
    """Return a usable ffmpeg binary, or None if none can be found.

    Resolution order, so a stale FFMPEG_PATH never breaks live view while
    ffmpeg is still installed:
      1. FFMPEG_PATH as an absolute path, if that file still exists. (A winget
         install pins a VERSIONED folder like ffmpeg-9.0.1-full_build; when
         ffmpeg auto-updates, that folder is renamed and the old absolute path
         stops existing -- which is what made live view intermittently report
         "ffmpeg not found" even though ffmpeg was still on PATH.)
      2. FFMPEG_PATH resolved on PATH (covers the plain "ffmpeg" default and a
         bare binary name).
      3. A plain "ffmpeg" on PATH as a last resort, so an absolute path that no
         longer exists still falls back to whatever winget/apt keeps current.
    """
    if FFMPEG_PATH and os.path.isabs(FFMPEG_PATH) and os.path.exists(FFMPEG_PATH):
        return FFMPEG_PATH
    found = shutil.which(FFMPEG_PATH) if FFMPEG_PATH else None
    if found:
        return found
    return shutil.which("ffmpeg")


def _ffmpeg_available() -> bool:
    """Whether a usable ffmpeg binary can be found (see _resolve_ffmpeg)."""
    return _resolve_ffmpeg() is not None


def _mjpeg_stream(rtsp_url: str, camera_id: int):
    """Yield multipart MJPEG frames transcoded on demand from one RTSP feed.

    A JPEG frame begins with the bytes FF D8 and ends with FF D9, and any FF
    inside the compressed data is byte-stuffed as FF 00, so scanning for those
    two markers is a safe way to cut the ffmpeg image2pipe output into frames.

    The try/finally guarantees the ffmpeg child is killed when the browser
    closes the connection (Starlette closes this generator), so no process and
    no camera connection is left running once nobody is watching.
    """
    # A test clip is a local file, not an RTSP URL. For a file we loop it
    # forever (-stream_loop -1) so the "camera" never goes dark, and we must not
    # pass -rtsp_transport (that option is only valid for an rtsp:// input).
    is_file = not re.match(r"^[a-zA-Z]+://", (rtsp_url or "").strip())

    ffmpeg_bin = _resolve_ffmpeg() or FFMPEG_PATH
    cmd = [ffmpeg_bin, "-nostdin", "-loglevel", "error"]

    # Decode any percent-encoded characters in the URL before handing to ffmpeg.
    # ffmpeg parses RTSP URLs itself and does NOT decode %40 → @ etc., so a URL
    # like rtsps://admin:Admin%40123@host/... will fail with "401 Unauthorized"
    # because ffmpeg sends the literal string Admin%40123 as the password.
    from urllib.parse import unquote
    rtsp_url_for_ffmpeg = unquote(rtsp_url or "")

    if is_file:
        cmd += ["-stream_loop", "-1", "-re"]
    else:
        cmd += ["-rtsp_transport", "tcp"]   # TCP is far more reliable than UDP
        # Cameras that enforce HTTPS/TLS on their RTSP port (rtsps://) use
        # self-signed certificates. Without tls_verify 0, ffmpeg refuses them.
        if rtsp_url_for_ffmpeg.lower().startswith("rtsps://"):
            cmd += ["-tls_verify", "0"]
    cmd += [
        "-i", rtsp_url_for_ffmpeg,
        "-an",                            # no audio
        "-r", str(max(1, LIVE_VIEW_FPS)),
        # Cap width, keep aspect (-2 keeps height even). Never upscale.
        "-vf", f"scale='min({max(160, LIVE_VIEW_MAX_WIDTH)},iw)':-2",
        "-f", "image2pipe",
        "-vcodec", "mjpeg",
        "-q:v", str(max(2, min(31, LIVE_VIEW_QUALITY))),
        "pipe:1",
    ]

    creationflags = 0
    if os.name == "nt":
        # Keep ffmpeg out of the server's console window on Windows.
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        bufsize=0, creationflags=creationflags,
    )

    deadline = time.monotonic() + max(10, LIVE_VIEW_MAX_SECONDS)
    boundary = f"--{MJPEG_BOUNDARY}\r\n".encode("ascii")
    buffer = b""
    try:
        while True:
            if time.monotonic() > deadline:
                break
            chunk = proc.stdout.read(16384)
            if not chunk:
                break                      # ffmpeg exited (camera gone, bad URL...)
            buffer += chunk

            while True:
                start = buffer.find(b"\xff\xd8")
                if start == -1:
                    # No frame start in sight; do not let junk grow unbounded.
                    if len(buffer) > 2_000_000:
                        buffer = b""
                    break
                end = buffer.find(b"\xff\xd9", start + 2)
                if end == -1:
                    # Frame is still arriving; drop anything before its start.
                    if start > 0:
                        buffer = buffer[start:]
                    break
                frame = buffer[start:end + 2]
                buffer = buffer[end + 2:]
                yield (
                    boundary
                    + b"Content-Type: image/jpeg\r\n"
                    + f"Content-Length: {len(frame)}\r\n\r\n".encode("ascii")
                    + frame
                    + b"\r\n"
                )
    except (GeneratorExit, asyncio.CancelledError):
        # Normal end of a viewing session: the browser closed the connection,
        # or the server is shutting down. Nothing to report -- just fall through
        # to the finally below, which releases ffmpeg. Swallowing these keeps
        # the console clean instead of logging a cancellation traceback per feed.
        pass
    except (BrokenPipeError, ConnectionError):
        # Client went away mid-write; also an ordinary disconnect.
        pass
    finally:
        for stop in (proc.terminate, proc.kill):
            try:
                if proc.poll() is None:
                    stop()
                    proc.wait(timeout=3)
            except Exception:
                pass


def _annotated_frame_path(camera_id: int) -> str:
    return os.path.join(LIVE_FRAME_DIR, f"cam_{camera_id}.jpg")


def _annotated_is_fresh(camera_id: int) -> bool:
    """Whether the detection worker is currently publishing this camera."""
    path = _annotated_frame_path(camera_id)
    try:
        return os.path.isfile(path) and \
            (time.time() - os.path.getmtime(path)) <= LIVE_ANNOTATED_MAX_AGE
    except OSError:
        return False


def _file_mjpeg_stream(camera_id: int):
    """Stream the worker's annotated frames for a camera as MJPEG.

    Reads the per-camera JPEG the detector rewrites a few times a second (with
    detection boxes already drawn) and pushes each new one to the browser. The
    detector writes atomically (temp file + rename), so a read is always a whole
    frame. If the frames go stale (worker stopped or feature turned off) the
    generator ends, and the browser's reconnect re-evaluates and falls back to
    the raw ffmpeg feed.
    """
    boundary = f"--{MJPEG_BOUNDARY}\r\n".encode("ascii")
    path = _annotated_frame_path(camera_id)
    deadline = time.monotonic() + max(10, LIVE_VIEW_MAX_SECONDS)
    last_mtime = None
    stale_since = None

    try:
        while time.monotonic() < deadline:
            try:
                mtime = os.path.getmtime(path)
            except OSError:
                mtime = None
            fresh = mtime is not None and (time.time() - mtime) <= LIVE_ANNOTATED_MAX_AGE
            if not fresh:
                # Give the worker a moment; if it stays quiet, end so the client
                # reconnects and falls back to the raw stream.
                stale_since = stale_since or time.monotonic()
                if time.monotonic() - stale_since > 4:
                    return
                time.sleep(0.2)
                continue
            stale_since = None
            if mtime != last_mtime:
                try:
                    with open(path, "rb") as fh:
                        frame = fh.read()
                except OSError:
                    time.sleep(0.1)
                    continue
                if frame[:2] == b"\xff\xd8" and frame[-2:] == b"\xff\xd9":
                    last_mtime = mtime
                    yield (
                        boundary
                        + b"Content-Type: image/jpeg\r\n"
                        + f"Content-Length: {len(frame)}\r\n\r\n".encode("ascii")
                        + frame + b"\r\n"
                    )
            time.sleep(0.12)
    except (GeneratorExit, asyncio.CancelledError, BrokenPipeError, ConnectionError):
        # Ordinary end of a viewing session (browser closed, or server shutdown).
        # Nothing to clean up here, so just stop quietly instead of letting a
        # cancellation traceback reach the log.
        return


@app.get("/api/cameras/{camera_id}/live")
def live_view(camera_id: int, request: Request, user: dict = Depends(current_user)):
    """Stream a single camera live to the browser as MJPEG.

    Prefers the detection worker's annotated frames (so the browser sees the
    same boxes the models draw); falls back to the raw ffmpeg transcode when no
    fresh annotated frame is available. Authenticated by the session cookie,
    permission-checked on cameras.can_view, and scoped so a guard can only watch
    cameras assigned to them.
    """
    require_permission(user, "cameras", "can_view")

    if not LIVE_VIEW_ENABLED:
        raise HTTPException(status_code=503, detail="Live view is disabled on this server.")

    scope_sql, params = camera_scope_sql(user, "camera_id")
    with db_cursor() as cur:
        cur.execute(
            f"""SELECT camera_id, camera_name, rtsp_url, plant_id
                  FROM camera_master
                 WHERE camera_id = %s AND deleted_at IS NULL AND {scope_sql}""",
            [camera_id] + params,
        )
        camera = cur.fetchone()
    if camera is None:
        raise HTTPException(status_code=404, detail="Camera not found.")

    # Audited once per viewing session, so "who watched which camera" is on the
    # record without a row per frame.
    record_action(user, "VIEW_CAMERA_LIVE", "cameras", camera["plant_id"],
                  {"camera_id": camera_id}, request)

    # Prefer the annotated feed from the detection worker.
    if _annotated_is_fresh(camera_id):
        stream = _file_mjpeg_stream(camera_id)
    else:
        # Raw fallback needs ffmpeg and a configured URL.
        if not (camera["rtsp_url"] or "").strip():
            raise HTTPException(status_code=400, detail="This camera has no RTSP URL configured.")
        if not _ffmpeg_available():
            raise HTTPException(
                status_code=501,
                detail="Live view needs ffmpeg on the server, but it was not found. "
                       "Install ffmpeg and make sure it is on PATH, or set FFMPEG_PATH in .env.",
            )
        stream = _mjpeg_stream(camera["rtsp_url"], camera_id)

    return StreamingResponse(
        stream,
        media_type=f"multipart/x-mixed-replace; boundary={MJPEG_BOUNDARY}",
        headers={"Cache-Control": "no-cache, no-store, private", "Pragma": "no-cache"},
    )


@app.get("/api/cameras/{camera_id}/frame")
def live_frame(camera_id: int, user: dict = Depends(current_user)):
    """Return the detection worker's most recent annotated JPEG for one camera.

    This is a single still image, NOT a stream. The Live view thumbnail strip
    polls it every couple of seconds instead of holding one persistent MJPEG
    connection per camera. A browser caps concurrent connections to one origin
    at about six, so a wall of more than six live streams would strand every
    camera past the sixth on "connecting..." forever; a short polled request
    opens and releases its connection immediately, so any number of thumbnails
    can refresh. Only the single camera on the main stage uses the real
    /live MJPEG stream.

    Permission-checked on cameras.can_view and scoped like live_view, but
    deliberately NOT audited -- it fires every couple of seconds per thumbnail,
    and "who watched which camera" is already recorded once by /live.
    """
    require_permission(user, "cameras", "can_view")

    scope_sql, params = camera_scope_sql(user, "camera_id")
    with db_cursor() as cur:
        cur.execute(
            f"""SELECT camera_id FROM camera_master
                 WHERE camera_id = %s AND deleted_at IS NULL AND {scope_sql}""",
            [camera_id] + params,
        )
        if cur.fetchone() is None:
            raise HTTPException(status_code=404, detail="Camera not found.")

    # Only serve the worker's annotated frame. If it is not currently publishing
    # this camera, there is no still to show -- 204 keeps the thumbnail on its
    # placeholder without logging an error.
    if not _annotated_is_fresh(camera_id):
        return Response(status_code=204)
    try:
        with open(_annotated_frame_path(camera_id), "rb") as fh:
            data = fh.read()
    except OSError:
        return Response(status_code=204)
    if not (data[:2] == b"\xff\xd8" and data[-2:] == b"\xff\xd9"):
        # A frame caught mid-write (should be rare: the worker writes atomically).
        return Response(status_code=204)
    return Response(
        content=data,
        media_type="image/jpeg",
        headers={"Cache-Control": "no-cache, no-store, private", "Pragma": "no-cache"},
    )


@app.post("/api/cameras")
def create_camera(payload: CameraIn, request: Request, user: dict = Depends(current_user)):
    require_permission(user, "cameras", "can_edit")
    _validate_choice(payload.status, CAMERA_STATUSES, "status")

    if not payload.plant_id:
        raise HTTPException(status_code=400, detail="plant_id is required.")
    if not payload.rtsp_url:
        raise HTTPException(status_code=400, detail="rtsp_url is required for a new camera.")
    if not is_global_admin(user) and user.get("plant_id") != payload.plant_id:
        raise HTTPException(status_code=403, detail="You can only add cameras to your own plant.")

    with db_cursor(commit=True) as cur:
        try:
            cur.execute(
                """INSERT INTO camera_master
                     (camera_name, camera_code, rtsp_url, brand_id, plant_id,
                      location_description, status, installed_date)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s) RETURNING camera_id, camera_name, plant_id""",
                (payload.camera_name.strip(), (payload.camera_code or "").strip(),
                 payload.rtsp_url.strip(), payload.brand_id, payload.plant_id,
                 (payload.location_description or "").strip(),
                 payload.status, payload.installed_date or None),
            )
            row = dict(cur.fetchone())
        except psycopg2.errors.UniqueViolation as exc:
            raise HTTPException(
                status_code=400,
                detail="A camera with that name already exists at this plant, "
                       "or that camera code is already in use.",
            ) from exc

    record_action(user, "CREATE_CAMERA", "cameras", row["plant_id"],
                  {"camera_id": row["camera_id"], "camera_name": row["camera_name"]}, request)
    return json_safe(row)


# ----------------------------------------------------------
# BULK CAMERA IMPORT  (upload an Excel sheet of ip/userid/password)
# ----------------------------------------------------------
# Standing up a site can mean adding dozens of cameras, which is tedious one at
# a time. This endpoint takes a single .xlsx with just three columns -- ip,
# userid and password -- and does the rest:
#   * a fresh plant ("Plant N", editable afterwards) is created to hold the batch
#   * each camera's RTSP URL is generated in the standard Hikvision-style format
#   * the cameras are inserted named "Camera 1".."Camera N"
# Everything else (zone, brand, code, location, real names) is deliberately left
# blank, to be filled in later from the per-camera Edit screen. Rows missing any
# mandatory field are skipped and reported back, so nothing fails silently.

# A sane ceiling so one upload cannot try to create tens of thousands of rows.
BULK_IMPORT_MAX_ROWS = _env_int("BULK_IMPORT_MAX_ROWS", 1000)

# Accepted header spellings -> canonical field. Matched case-insensitively with
# surrounding whitespace stripped, so "IP Address", "User ID", "Password" work.
_BULK_HEADER_ALIASES = {
    "ip": "ip", "ip address": "ip", "ipaddress": "ip", "ip_address": "ip",
    "host": "ip",
    "userid": "userid", "user id": "userid", "user_id": "userid",
    "username": "userid", "user name": "userid", "user": "userid",
    "password": "password", "pass": "password", "pwd": "password",
}


def _build_bulk_rtsp(ip: str, userid: str, password: str) -> str:
    """Compose the standard RTSP URL used for every bulk-imported camera."""
    return f"rtsp://{userid}:{password}@{ip}:554/Streaming/Channels/101"


def _create_auto_plant(cur) -> dict:
    """Create and return a fresh auto-numbered plant ("Plant N") for a batch.

    N is one past the highest existing "Plant N"; the (name, code) pair is made
    unique defensively so an existing code or a concurrent insert cannot clash.
    """
    cur.execute(
        "SELECT plant_name FROM plant_master WHERE plant_name ~ '^Plant [0-9]+$'"
    )
    highest = 0
    for prow in cur.fetchall():
        try:
            highest = max(highest, int(prow["plant_name"].split()[1]))
        except (IndexError, ValueError):
            pass
    n = highest + 1
    while True:
        name, code = f"Plant {n}", f"PLANT{n}"
        cur.execute(
            "SELECT 1 FROM plant_master WHERE plant_name = %s OR plant_code = %s",
            (name, code),
        )
        if not cur.fetchone():
            break
        n += 1
    cur.execute(
        """INSERT INTO plant_master (plant_code, plant_name, plant_type, is_active)
           VALUES (%s, %s, 'manufacturing', TRUE)
           RETURNING plant_id, plant_code, plant_name""",
        (code, name),
    )
    return dict(cur.fetchone())


@app.post("/api/cameras/bulk-import")
async def bulk_import_cameras(
    request: Request,
    file: UploadFile = File(...),
    user: dict = Depends(current_user),
):
    """Create many cameras at once from an uploaded .xlsx of ip/userid/password.

    A new plant ("Plant N") is created to hold the batch; cameras are named
    "Camera 1".."Camera N" with RTSP URLs generated in the standard format.
    Rows missing any mandatory field are skipped and reported back.
    """
    require_permission(user, "cameras", "can_edit")

    ext = os.path.splitext((file.filename or "").strip())[1].lower()
    if ext not in (".xlsx", ".xlsm"):
        raise HTTPException(
            status_code=400,
            detail="Upload an Excel .xlsx file with columns: ip, userid, password.",
        )

    try:
        raw = await file.read()
    finally:
        await file.close()
    if not raw:
        raise HTTPException(status_code=400, detail="The uploaded file was empty.")

    from openpyxl import load_workbook
    try:
        wb = load_workbook(io.BytesIO(raw), read_only=True, data_only=True)
        ws = wb.active
        all_rows = list(ws.iter_rows(values_only=True))
        wb.close()
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=400, detail="Could not read that file as an Excel workbook."
        ) from exc

    # ---- Locate the header row (first non-empty row) ----
    header_idx = None
    for i, r in enumerate(all_rows):
        if r and any(c is not None and str(c).strip() != "" for c in r):
            header_idx, header = i, r
            break
    if header_idx is None:
        raise HTTPException(status_code=400, detail="The sheet is empty.")

    # ---- Map the three mandatory columns from the header ----
    col_index = {}
    for idx, cell in enumerate(header):
        if cell is None:
            continue
        key = _BULK_HEADER_ALIASES.get(str(cell).strip().lower())
        if key and key not in col_index:
            col_index[key] = idx

    missing_cols = [f for f in ("ip", "userid", "password") if f not in col_index]
    if missing_cols:
        raise HTTPException(
            status_code=400,
            detail=f"Missing required column(s): {', '.join(missing_cols)}. "
                   "The sheet must have ip, userid and password columns.",
        )

    data_rows = all_rows[header_idx + 1:]
    if len(data_rows) > BULK_IMPORT_MAX_ROWS:
        raise HTTPException(
            status_code=400,
            detail=f"Too many rows ({len(data_rows)}). "
                   f"The limit is {BULK_IMPORT_MAX_ROWS} per upload.",
        )

    def _cell(row, field) -> str:
        i = col_index[field]
        if i >= len(row):
            return ""
        v = row[i]
        if v is None:
            return ""
        # A purely-numeric cell (e.g. an all-digit password) comes back as a
        # number; render whole numbers without a trailing ".0".
        if isinstance(v, float) and v.is_integer():
            v = int(v)
        return str(v).strip()

    # ---- Validate rows: collect the good ones, report the rest ----
    valid, skipped, seen_ips = [], [], set()
    for j, r in enumerate(data_rows):
        line = header_idx + 2 + j  # 1-based sheet line for human-friendly errors
        if not r or all(c is None or str(c).strip() == "" for c in r):
            continue  # silently ignore fully blank rows
        ip, userid, password = _cell(r, "ip"), _cell(r, "userid"), _cell(r, "password")
        missing_fields = [name for name, v in
                          (("ip", ip), ("userid", userid), ("password", password)) if not v]
        if missing_fields:
            skipped.append({"row": line, "reason": f"missing {', '.join(missing_fields)}"})
            continue
        if ip in seen_ips:
            skipped.append({"row": line, "reason": f"duplicate ip {ip} in sheet"})
            continue
        seen_ips.add(ip)
        valid.append((ip, userid, password))

    if not valid:
        detail = "No valid rows to import."
        if skipped:
            detail += f" {len(skipped)} row(s) had problems."
        raise HTTPException(status_code=400, detail=detail)

    # ---- Cr  the batch plant and insert the cameras ----
    with db_cursor(commit=True) as cur:
        plant = _create_auto_plant(cur)
        created = []
        for n, (ip, userid, password) in enumerate(valid, start=1):
            cur.execute(
                """INSERT INTO camera_master
                     (camera_name, rtsp_url, plant_id, status)
                   VALUES (%s, %s, %s, 'active')
                   RETURNING camera_id, camera_name""",
                (f"Camera {n}", _build_bulk_rtsp(ip, userid, password), plant["plant_id"]),
            )
            crow = cur.fetchone()
            created.append({
                "camera_id": crow["camera_id"],
                "camera_name": crow["camera_name"],
                "ip": ip,
            })

    record_action(user, "BULK_IMPORT_CAMERAS", "cameras", plant["plant_id"],
                  {"plant_code": plant["plant_code"],
                   "created": len(created), "skipped": len(skipped)}, request)

    return {
        "plant_id": plant["plant_id"],
        "plant_code": plant["plant_code"],
        "plant_name": plant["plant_name"],
        "created_count": len(created),
        "skipped_count": len(skipped),
        "created": created,
        "skipped": skipped,
        "detail": f"Imported {len(created)} camera(s) into {plant['plant_name']}."
                  + (f" {len(skipped)} row(s) skipped." if skipped else ""),
    }


# ----------------------------------------------------------
# TEST CLIP  (upload a video, run the whole workflow against it)
# ----------------------------------------------------------
# A convenience for verifying the platform end to end. An uploaded clip is
# registered as an ordinary "Test Clip" camera with every detection feature
# switched on, so the detection worker processes it exactly like a live feed:
# it raises real alerts, they land in history, notifications fire, and the clip
# shows in Live view with detection boxes drawn -- all through the existing
# pipeline, with no special-casing anywhere downstream.

def _ensure_test_plant() -> int:
    """Return the id of the shared test plant, creating it once if needed."""
    with db_cursor(commit=True) as cur:
        cur.execute("SELECT plant_id FROM plant_master WHERE plant_code = %s",
                    (TEST_PLANT_CODE,))
        row = cur.fetchone()
        if row:
            return row["plant_id"]
        # ON CONFLICT ... RETURNING so a concurrent first upload still gets an id.
        cur.execute(
            """INSERT INTO plant_master (plant_code, plant_name, plant_type)
               VALUES (%s, %s, 'manufacturing')
               ON CONFLICT (plant_code)
                 DO UPDATE SET plant_name = EXCLUDED.plant_name
               RETURNING plant_id""",
            (TEST_PLANT_CODE, "Test / Demo"),
        )
        return cur.fetchone()["plant_id"]


@app.post("/api/test-clip")
async def upload_test_clip(
    request: Request,
    file: UploadFile = File(...),
    user: dict = Depends(current_user),
):
    """Upload a video clip and register it as the reusable "Test Clip" camera.

    The clip is saved to TEST_CLIP_DIR, a single "Test Clip" camera is created
    or repointed at the new file, and every detection feature is enabled on it
    (whole-frame, default confidence). The detection worker then picks it up via
    /api/detection/config on its next refresh and runs it like any camera.
    """
    require_permission(user, "cameras", "can_edit")

    orig_name = (file.filename or "clip").strip()
    ext = os.path.splitext(orig_name)[1].lower()
    if ext not in TEST_CLIP_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported video type {ext or '(none)'!r}. "
                   f"Use one of: {', '.join(TEST_CLIP_EXTENSIONS)}.",
        )

    os.makedirs(TEST_CLIP_DIR, exist_ok=True)
    saved_name = f"test_clip_{uuid.uuid4().hex}{ext}"
    saved_path = os.path.join(TEST_CLIP_DIR, saved_name)

    # Stream to disk in chunks so a large clip never has to sit in memory.
    size = 0
    try:
        with open(saved_path, "wb") as out:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                out.write(chunk)
    finally:
        await file.close()

    if size == 0:
        try:
            os.remove(saved_path)
        except OSError:
            pass
        raise HTTPException(status_code=400, detail="The uploaded file was empty.")

    # A plant-scoped user keeps the test camera in their own plant so it stays
    # inside their view; a Super Admin (no single plant) uses the shared test
    # plant. Either way the camera is visible to whoever uploaded it.
    plant_id = user.get("plant_id") or _ensure_test_plant()

    old_path = None
    with db_cursor(commit=True) as cur:
        cur.execute(
            "SELECT camera_id, rtsp_url FROM camera_master WHERE camera_code = %s",
            (TEST_CLIP_CAMERA_CODE,),
        )
        existing = cur.fetchone()
        if existing:
            camera_id = existing["camera_id"]
            old_path = existing["rtsp_url"]
            cur.execute(
                """UPDATE camera_master
                      SET rtsp_url = %s, status = 'active', plant_id = %s,
                          last_stream_status = '', deleted_at = NULL
                    WHERE camera_id = %s""",
                (saved_path, plant_id, camera_id),
            )
        else:
            cur.execute(
                """INSERT INTO camera_master
                     (camera_name, camera_code, rtsp_url, plant_id,
                      location_description, status)
                   VALUES (%s, %s, %s, %s, %s, 'active')
                   RETURNING camera_id""",
                ("Test Clip", TEST_CLIP_CAMERA_CODE, saved_path, plant_id,
                 "Uploaded test clip (end-to-end workflow testing)"),
            )
            camera_id = cur.fetchone()["camera_id"]

        # Enable every detection feature over the whole frame (no ROI) at the
        # feature's default confidence, so the clip exercises all alert types.
        for code in sorted(DETECTION_FEATURE_CODES):
            cur.execute(
                """INSERT INTO camera_feature_config
                     (camera_id, feature_code, is_enabled, updated_by, updated_at)
                   VALUES (%s, %s, TRUE, %s, NOW())
                   ON CONFLICT (camera_id, feature_code) DO UPDATE SET
                     is_enabled = TRUE,
                     updated_by = EXCLUDED.updated_by,
                     updated_at = NOW()""",
                (camera_id, code, user.get("user_id")),
            )

    # Drop the previously uploaded clip, if any, so old files do not pile up.
    if old_path and old_path != saved_path:
        try:
            abs_old = os.path.abspath(old_path)
            if abs_old.startswith(os.path.abspath(TEST_CLIP_DIR)) and os.path.isfile(abs_old):
                os.remove(abs_old)
        except OSError:
            pass

    record_action(user, "UPLOAD_TEST_CLIP", "cameras", plant_id,
                  {"camera_id": camera_id, "filename": orig_name}, request)
    return {
        "camera_id": camera_id,
        "camera_name": "Test Clip",
        "plant_id": plant_id,
        "features_enabled": sorted(DETECTION_FEATURE_CODES),
        "detail": "Test clip uploaded. Make sure the detection worker "
                  "(python detector.py) is running to generate alerts.",
    }


@app.put("/api/cameras/{camera_id}")
def update_camera(
    camera_id: int, payload: CameraIn, request: Request, user: dict = Depends(current_user)
):
    """Update a camera. A blank rtsp_url means "keep the existing URL"."""
    require_permission(user, "cameras", "can_edit")
    _validate_choice(payload.status, CAMERA_STATUSES, "status")

    with db_cursor(commit=True) as cur:
        cur.execute(
            "SELECT plant_id FROM camera_master "
            "WHERE camera_id = %s AND deleted_at IS NULL",
            (camera_id,),
        )
        existing = cur.fetchone()
        if existing is None:
            raise HTTPException(status_code=404, detail="Camera not found.")
        if not is_global_admin(user) and user.get("plant_id") != existing["plant_id"]:
            raise HTTPException(status_code=403, detail="You can only modify your own plant's cameras.")

        target_plant = payload.plant_id or existing["plant_id"]

        fields = {
            "camera_name": payload.camera_name.strip(),
            "camera_code": (payload.camera_code or "").strip(),
            "brand_id": payload.brand_id,
            "plant_id": target_plant,
            "location_description": (payload.location_description or "").strip(),
            "status": payload.status,
            "installed_date": payload.installed_date or None,
        }
        # Only overwrite the credential when a new one was actually supplied.
        if payload.rtsp_url:
            fields["rtsp_url"] = payload.rtsp_url.strip()

        set_sql = ", ".join(f"{k} = %s" for k in fields)
        try:
            cur.execute(
                f"UPDATE camera_master SET {set_sql} WHERE camera_id = %s "
                f"RETURNING camera_id, camera_name, plant_id",
                list(fields.values()) + [camera_id],
            )
            row = dict(cur.fetchone())
        except psycopg2.errors.UniqueViolation as exc:
            raise HTTPException(
                status_code=400,
                detail="A camera with that name already exists at this plant, "
                       "or that camera code is already in use.",
            ) from exc

    record_action(user, "UPDATE_CAMERA", "cameras", row["plant_id"],
                  {"camera_id": camera_id, "camera_name": row["camera_name"]}, request)
    return json_safe(row)


@app.delete("/api/cameras/{camera_id}")
def delete_camera(camera_id: int, request: Request, user: dict = Depends(current_user)):
    require_permission(user, "cameras", "can_delete")
    with db_cursor(commit=True) as cur:
        cur.execute(
            "SELECT camera_name, plant_id, deleted_at FROM camera_master WHERE camera_id = %s",
            (camera_id,),
        )
        existing = cur.fetchone()
        if existing is None or existing["deleted_at"] is not None:
            raise HTTPException(status_code=404, detail="Camera not found.")
        if not is_global_admin(user) and user.get("plant_id") != existing["plant_id"]:
            raise HTTPException(status_code=403, detail="You can only delete your own plant's cameras.")

        # Unlink the direct_camera device and reset it to a completely fresh
        # state — clear the assigned IP and detected RTSP URL so it reappears
        # in Camera Config exactly like a newly discovered device.
        cur.execute(
            """UPDATE direct_camera
               SET camera_id        = NULL,
                   status           = 'discovered',
                   assigned_ip      = NULL,
                   detected_rtsp_url = NULL
               WHERE camera_id = %s""",
            (camera_id,),
        )
        # HARD DELETE — cascades to alert_log, camera_health_log,
        # camera_feature_config, camera_security_assignment, recording_config.
        cur.execute("DELETE FROM camera_master WHERE camera_id = %s", (camera_id,))

    record_action(user, "DELETE_CAMERA", "cameras", existing["plant_id"],
                  {"camera_id": camera_id, "camera_name": existing["camera_name"]}, request)
    return {"status": "success", "deleted_camera_id": camera_id}


@app.post("/api/cameras/{camera_id}/test")
def test_camera(camera_id: int, request: Request, user: dict = Depends(current_user)):
    """Probe one camera's RTSP port on demand."""
    require_permission(user, "cameras", "can_view")
    scope_sql, params = camera_scope_sql(user, "camera_id")

    with db_cursor() as cur:
        cur.execute(
            f"""SELECT camera_id, rtsp_url, last_stream_status, plant_id
                  FROM camera_master
                 WHERE camera_id = %s AND deleted_at IS NULL AND {scope_sql}""",
            [camera_id] + params,
        )
        camera = cur.fetchone()
    if camera is None:
        raise HTTPException(status_code=404, detail="Camera not found.")

    stream_status, latency, error = probe_camera(camera["rtsp_url"])
    record_health(camera_id, camera["last_stream_status"], stream_status, latency, error)
    return {
        "camera_id": camera_id,
        "stream_status": stream_status,
        "latency_ms": latency,
        "error_message": error,
    }


class RtspTestIn(BaseModel):
    rtsp_url: str = Field(..., max_length=500)


@app.post("/api/cameras/test-connection")
def test_rtsp_connection(
    payload: RtspTestIn, request: Request, user: dict = Depends(current_user)
):
    """Probe an RTSP URL before the camera is saved.

    Lets whoever is adding a camera confirm the link is right without creating a
    record first, which matters when onboarding hundreds of cameras.

    Restricted to cameras.can_edit (Plant IT and Super Admin). Worth being
    explicit about why: this endpoint will open a TCP connection to any host:port
    it is given, so it could be used to probe which internal services are
    listening. Limiting it to the roles that already configure network devices
    keeps that in the hands of people who can do it anyway, and the response
    carries only reachable/unreachable plus latency - never any data read back
    from the target.
    """
    require_permission(user, "cameras", "can_edit")

    rtsp_url = (payload.rtsp_url or "").strip()
    if not rtsp_url:
        raise HTTPException(status_code=400, detail="An RTSP URL is required.")

    host, port = parse_rtsp_target(rtsp_url)
    if not host:
        raise HTTPException(
            status_code=400,
            detail="That URL has no resolvable host. Expected something like "
                   "rtsp://user:password@10.0.0.21:554/Streaming/Channels/101",
        )

    stream_status, latency_ms, error_message = probe_camera(rtsp_url)

    # Audited because it reaches out to an arbitrary address.
    record_action(user, "TEST_RTSP_CONNECTION", "cameras", user.get("plant_id"),
                  {"host": host, "port": port, "result": stream_status}, request)

    return {
        "stream_status": stream_status,
        "reachable": stream_status == "online",
        "host": host,
        "port": port,
        "latency_ms": latency_ms,
        "error_message": error_message,
    }


@app.get("/api/camera-health")
def list_camera_health(
    camera_id: Optional[int] = None,
    limit: int = Query(100, ge=1, le=500),
    user: dict = Depends(current_user),
):
    """Health history for cameras this user can see."""
    require_permission(user, "cameras", "can_view")
    scope_sql, params = camera_scope_sql(user, "h.camera_id")
    where = [scope_sql]
    if camera_id:
        where.append("h.camera_id = %s")
        params.append(camera_id)

    with db_cursor() as cur:
        cur.execute(
            f"""SELECT h.*, c.camera_name, p.plant_code
                  FROM camera_health_log h
                  JOIN camera_master c ON c.camera_id = h.camera_id
                  JOIN plant_master  p ON p.plant_id  = c.plant_id
                 WHERE {' AND '.join(where)} AND c.deleted_at IS NULL
                 ORDER BY h.checked_at DESC
                 LIMIT %s""",
            params + [limit],
        )
        return rows_to_json(cur.fetchall())


# ==========================================================
# 6b. CAMERA AI FEATURE CONFIGURATION
# ----------------------------------------------------------
# The per-camera on/off toggles and coverage areas that drive the standalone
# detection worker. The catalog itself (DETECTION_FEATURES) is fixed in code;
# this is where each camera says which of those features are on and where they
# look.
# ==========================================================

def _feature_catalog_public() -> List[dict]:
    """The feature catalog as the frontend needs it (no internal model keys)."""
    return [
        {
            "code": f["code"],
            "name": f["name"],
            "alert_type_code": f["alert_type_code"],
            "needs_roi": f["needs_roi"],
            "roi_shape": f["roi_shape"],
            "default_params": f["params"],
        }
        for f in DETECTION_FEATURES
    ]


def _load_feature_config(cur, camera_id: int) -> dict:
    """Return {feature_code: config_row} for one camera (only stored rows)."""
    cur.execute(
        """SELECT feature_code, is_enabled, roi_polygon, min_confidence, params,
                  updated_at
             FROM camera_feature_config WHERE camera_id = %s""",
        (camera_id,),
    )
    return {row["feature_code"]: json_safe(dict(row)) for row in cur.fetchall()}


def _camera_in_scope(cur, camera_id: int, user: dict):
    """Fetch a camera the user may see, or raise 404/403. Returns the row."""
    scope_sql, params = camera_scope_sql(user, "camera_id")
    cur.execute(
        f"""SELECT camera_id, camera_name, plant_id
              FROM camera_master
             WHERE camera_id = %s AND deleted_at IS NULL AND {scope_sql}""",
        [camera_id] + params,
    )
    row = cur.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Camera not found.")
    return row


@app.get("/api/detection-features")
def list_detection_features(user: dict = Depends(current_user)):
    """The fixed catalog of AI features the platform can run per camera."""
    require_permission(user, "cameras", "can_view")
    return _feature_catalog_public()


@app.get("/api/cameras/{camera_id}/features")
def get_camera_features(camera_id: int, user: dict = Depends(current_user)):
    """Every feature merged with this camera's stored config (defaults filled in).

    The response is one entry per feature in the catalog, so the UI can render a
    complete toggle list without guessing which rows exist yet.
    """
    require_permission(user, "cameras", "can_view")
    with db_cursor() as cur:
        _camera_in_scope(cur, camera_id, user)
        stored = _load_feature_config(cur, camera_id)

    features = []
    for f in DETECTION_FEATURES:
        cfg = stored.get(f["code"]) or {}
        features.append({
            "code": f["code"],
            "name": f["name"],
            "alert_type_code": f["alert_type_code"],
            "needs_roi": f["needs_roi"],
            "roi_shape": f["roi_shape"],
            "default_params": f["params"],
            "is_enabled": bool(cfg.get("is_enabled", False)),
            "roi_polygon": cfg.get("roi_polygon"),
            "min_confidence": cfg.get("min_confidence"),
            "params": cfg.get("params") or {},
            "updated_at": cfg.get("updated_at"),
        })
    return {"camera_id": camera_id, "features": features}


def _validate_roi(roi) -> Optional[list]:
    """Validate an ROI polygon: a list of [x, y] points in 0..1, or None."""
    if roi in (None, "", []):
        return None
    if not isinstance(roi, list) or len(roi) < 2:
        raise HTTPException(status_code=400,
                            detail="roi_polygon must be a list of at least 2 [x,y] points.")
    cleaned = []
    for point in roi:
        if (not isinstance(point, (list, tuple)) or len(point) != 2):
            raise HTTPException(status_code=400, detail="Each ROI point must be [x, y].")
        try:
            x, y = float(point[0]), float(point[1])
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="ROI coordinates must be numbers.")
        # Clamp to the normalised range rather than rejecting tiny overshoots.
        cleaned.append([min(1.0, max(0.0, x)), min(1.0, max(0.0, y))])
    return cleaned


@app.put("/api/cameras/{camera_id}/features/{feature_code}")
def set_camera_feature(
    camera_id: int, feature_code: str, payload: FeatureConfigIn,
    request: Request, user: dict = Depends(current_user),
):
    """Turn one feature on/off for one camera and store its ROI and tunables."""
    require_permission(user, "cameras", "can_edit")
    if feature_code not in DETECTION_FEATURE_CODES:
        raise HTTPException(status_code=404, detail=f"Unknown feature {feature_code!r}.")

    roi = _validate_roi(payload.roi_polygon)
    conf = payload.min_confidence
    if conf is not None and not (0 <= conf <= 1):
        raise HTTPException(status_code=400, detail="min_confidence must be between 0 and 1.")
    params_json = json.dumps(payload.params) if payload.params is not None else None
    roi_json = json.dumps(roi) if roi is not None else None

    with db_cursor(commit=True) as cur:
        camera = _camera_in_scope(cur, camera_id, user)
        if not is_global_admin(user) and user.get("plant_id") != camera["plant_id"]:
            raise HTTPException(status_code=403,
                                detail="You can only configure your own plant's cameras.")
        cur.execute(
            """INSERT INTO camera_feature_config
                 (camera_id, feature_code, is_enabled, roi_polygon, min_confidence,
                  params, updated_by, updated_at)
               VALUES (%s,%s,%s,%s::jsonb,%s,%s::jsonb,%s,NOW())
               ON CONFLICT (camera_id, feature_code) DO UPDATE SET
                 is_enabled = EXCLUDED.is_enabled,
                 roi_polygon = EXCLUDED.roi_polygon,
                 min_confidence = EXCLUDED.min_confidence,
                 params = EXCLUDED.params,
                 updated_by = EXCLUDED.updated_by,
                 updated_at = NOW()
               RETURNING config_id, feature_code, is_enabled, roi_polygon,
                         min_confidence, params, updated_at""",
            (camera_id, feature_code, payload.is_enabled, roi_json, conf,
             params_json, user.get("user_id")),
        )
        row = dict(cur.fetchone())

    record_action(user, "SET_CAMERA_FEATURE", "cameras", camera["plant_id"],
                  {"camera_id": camera_id, "feature": feature_code,
                   "enabled": payload.is_enabled}, request)
    return json_safe(row)


@app.get("/api/detection/config")
def detection_worker_config(client: dict = Depends(require_service_client)):
    """Feed the standalone detection worker every enabled camera+feature.

    Authenticated by the same X-API-Key as ingestion. This is the ONE place the
    credentialed RTSP URL leaves the server besides the Super-Admin reveal and
    ffmpeg live view, and it only ever goes to the trusted detection service. A
    plant-scoped key is limited to its own plant's cameras.
    """
    restrict_plant_id = client.get("plant_id")
    # EVERY active camera is returned, even one with no feature toggled on,
    # because camera tampering is always-on and must be analysed on all of them.
    # A LEFT JOIN (instead of the old inner join) is what keeps a camera with no
    # enabled feature in the result; its "features" list is simply empty and the
    # worker runs only tampering on it.
    where = ["c.status = 'active'", "c.deleted_at IS NULL"]
    params: list = []
    if restrict_plant_id:
        where.append("c.plant_id = %s")
        params.append(restrict_plant_id)

    with db_cursor() as cur:
        cur.execute(
            f"""SELECT c.camera_id, c.camera_code, c.camera_name, c.rtsp_url,
                       c.plant_id,
                       fc.feature_code, fc.roi_polygon, fc.min_confidence, fc.params
                  FROM camera_master c
                  LEFT JOIN camera_feature_config fc
                         ON fc.camera_id = c.camera_id AND fc.is_enabled = TRUE
                 WHERE {' AND '.join(where)}
                 ORDER BY c.camera_id""",
            params,
        )
        rows = cur.fetchall()

    cameras: dict = {}
    for row in rows:
        row = dict(row)
        cam = cameras.setdefault(row["camera_id"], {
            "camera_id": row["camera_id"],
            "camera_code": row["camera_code"],
            "camera_name": row["camera_name"],
            "rtsp_url": row["rtsp_url"],
            "plant_id": row["plant_id"],
            # Tampering is implicit and always on; the worker needs no config
            # row for it and it can never be turned off from the UI.
            "tamper_enabled": True,
            "features": [],
        })
        # A camera with no enabled feature yields one row with NULL feature_code
        # from the LEFT JOIN -- skip adding a phantom feature for it.
        if row.get("feature_code"):
            cam["features"].append(json_safe({
                "feature_code": row["feature_code"],
                "roi_polygon": row["roi_polygon"],
                "min_confidence": row["min_confidence"],
                "params": row["params"] or {},
            }))

    # The catalog travels with the config so the worker maps feature -> model
    # and alert type without hardcoding a second copy of the list. Tampering's
    # alert code is included here too so the worker does not hardcode it.
    catalog = {f["code"]: {"model": f["model"],
                           "alert_type_code": f["alert_type_code"],
                           "roi_shape": f["roi_shape"],
                           "default_params": f["params"]}
               for f in DETECTION_FEATURES}
    catalog["camera_tamper"] = {"model": None,
                                "alert_type_code": "CAMERA_TAMPER",
                                "roi_shape": None,
                                "default_params": {}}
    return {"catalog": catalog, "cameras": list(cameras.values())}


# ==========================================================
# 7. USERS
# ==========================================================

@app.get("/api/users")
def list_users(user: dict = Depends(current_user)):
    """Users this person may see. Non-admins are confined to their own plant,
    which keeps one plant's roster private from another."""
    require_permission(user, "users", "can_view")
    scope_sql, params = plant_scope_sql(user, "u.plant_id")

    with db_cursor() as cur:
        cur.execute(
            f"""SELECT u.user_id, u.bnest_employee_id, u.full_name, u.email,
                       u.role_id, u.plant_id, u.department, u.phone,
                       u.is_active, u.last_login, u.created_at,
                       (u.password_hash IS NOT NULL) AS has_local_password,
                       r.role_name, p.plant_code, p.plant_name
                  FROM users_master u
                  LEFT JOIN role_master  r ON r.role_id  = u.role_id
                  LEFT JOIN plant_master p ON p.plant_id = u.plant_id
                 WHERE {scope_sql}
                 ORDER BY u.full_name NULLS LAST, u.bnest_employee_id""",
            params,
        )
        return rows_to_json(cur.fetchall())


def _validate_user_scope(cur, role_id: int, plant_id: Optional[int]):
    """Every role except the global admins (Super Admin / Admin) must be tied to
    exactly one plant.

    Without this a Plant Head with no plant would silently see nothing, and a
    Security guard could never be routed any alerts.
    """
    cur.execute("SELECT role_name FROM role_master WHERE role_id = %s", (role_id,))
    row = cur.fetchone()
    if row is None:
        raise HTTPException(status_code=400, detail="That role does not exist.")
    role_name = row["role_name"]
    if role_name not in ("superadmin", "admin") and not plant_id:
        raise HTTPException(
            status_code=400,
            detail=f"A {role_name} must be assigned to a plant.",
        )
    return role_name


@app.post("/api/users")
def create_user(payload: UserIn, request: Request, user: dict = Depends(current_user)):
    """Create a user from just an employee code + role (+ plant for non-admins).

    Name/email/department/phone fill themselves in from BNest on the person's
    first login; an email may optionally be set now so alerts can reach them
    before then. The account's editable feature set is seeded from its role.
    """
    require_permission(user, "users", "can_edit")
    if not payload.bnest_employee_id.strip():
        raise HTTPException(status_code=400, detail="An employee code is required.")

    email = ""
    if payload.email:
        email = sanitize_email(payload.email)
        if not email:
            raise HTTPException(status_code=400, detail="That email address is not valid.")

    with db_cursor(commit=True) as cur:
        role_name = _validate_user_scope(cur, payload.role_id, payload.plant_id)

        # Role-based rules (Super Admin creation, Plant-Head-account protection).
        _assert_can_manage_target(user, role_name)
        # Plant scoping: a non-admin may only add people to their own plant.
        if not is_global_admin(user) and payload.plant_id != user.get("plant_id"):
            raise HTTPException(status_code=403, detail="You can only add users to your own plant.")

        cur.execute(
            "SELECT 1 FROM users_master WHERE LOWER(bnest_employee_id) = LOWER(%s)",
            (payload.bnest_employee_id.strip(),),
        )
        if cur.fetchone():
            raise HTTPException(status_code=400, detail="That employee ID already exists.")

        # A blank password means BNest is the only way in for this account.
        password_hash = hash_password(payload.password) if payload.password else None

        cur.execute(
            """INSERT INTO users_master
                 (bnest_employee_id, full_name, email, role_id, plant_id,
                  department, phone, password_hash, is_active)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
               RETURNING user_id, bnest_employee_id, plant_id""",
            (payload.bnest_employee_id.strip(), (payload.full_name or "").strip(), email,
             payload.role_id, payload.plant_id, (payload.department or "").strip(),
             (payload.phone or "").strip(), password_hash, payload.is_active),
        )
        row = dict(cur.fetchone())
        cur.execute(
            "INSERT INTO notification_preference (user_id) VALUES (%s) ON CONFLICT DO NOTHING",
            (row["user_id"],),
        )
        # Seed the new account's editable feature set from its role template.
        seed_user_permissions(cur, row["user_id"], payload.role_id)

    record_action(user, "CREATE_USER", "users", row["plant_id"],
                  {"user_id": row["user_id"], "employee_id": row["bnest_employee_id"],
                   "role": role_name}, request)
    return json_safe(row)


@app.put("/api/users/{target_user_id}")
def update_user(
    target_user_id: int, payload: UserIn, request: Request, user: dict = Depends(current_user)
):
    """Edit a user's role, plant, email, active flag and per-user features.

    Feature handling: an explicit `permissions` payload replaces the set; if the
    role changed and no explicit set was sent, the features reset to the new
    role's template; an unchanged role leaves any per-user tuning intact.
    """
    require_permission(user, "users", "can_edit")

    email = ""
    if payload.email:
        email = sanitize_email(payload.email)
        if not email:
            raise HTTPException(status_code=400, detail="That email address is not valid.")

    with db_cursor(commit=True) as cur:
        cur.execute(
            """SELECT u.plant_id, u.role_id, r.role_name
                 FROM users_master u
                 LEFT JOIN role_master r ON r.role_id = u.role_id
                WHERE u.user_id = %s""",
            (target_user_id,),
        )
        existing = cur.fetchone()
        if existing is None:
            raise HTTPException(status_code=404, detail="User not found.")

        new_role_name = _validate_user_scope(cur, payload.role_id, payload.plant_id)

        # The actor must be allowed to manage this account both as it stands and
        # as it will become (covers Super Admin and Plant-Head-account rules).
        _assert_can_manage_target(user, existing["role_name"])
        _assert_can_manage_target(user, new_role_name)

        if not is_global_admin(user):
            if existing["plant_id"] != user.get("plant_id"):
                raise HTTPException(status_code=403, detail="You can only modify your own plant's users.")
            if payload.plant_id != user.get("plant_id"):
                raise HTTPException(status_code=403, detail="You cannot move a user to another plant.")

        # Nobody but a Super Admin may widen their own access.
        editing_self = target_user_id == user["user_id"]
        if editing_self and not is_superadmin(user):
            if payload.permissions is not None or payload.role_id != existing["role_id"]:
                raise HTTPException(
                    status_code=403,
                    detail="You cannot change your own role or permissions.",
                )

        fields = {
            "bnest_employee_id": payload.bnest_employee_id.strip(),
            "full_name": (payload.full_name or "").strip(),
            "email": email,
            "role_id": payload.role_id,
            "plant_id": payload.plant_id,
            "department": (payload.department or "").strip(),
            "phone": (payload.phone or "").strip(),
            "is_active": payload.is_active,
        }
        if payload.password:
            fields["password_hash"] = hash_password(payload.password)

        set_sql = ", ".join(f"{k} = %s" for k in fields)
        cur.execute(
            f"UPDATE users_master SET {set_sql} WHERE user_id = %s "
            f"RETURNING user_id, bnest_employee_id, plant_id",
            list(fields.values()) + [target_user_id],
        )
        row = dict(cur.fetchone())

        # Apply the feature set.
        if payload.permissions is not None:
            _write_user_permissions(cur, target_user_id, payload.permissions)
        elif payload.role_id != existing["role_id"]:
            seed_user_permissions(cur, target_user_id, payload.role_id)

    record_action(user, "UPDATE_USER", "users", row["plant_id"],
                  {"user_id": target_user_id, "employee_id": row["bnest_employee_id"]}, request)
    return json_safe(row)


@app.get("/api/users/{target_user_id}/permissions")
def get_user_permissions(target_user_id: int, user: dict = Depends(current_user)):
    """The effective feature set for one user, for the edit screen.

    Every module is returned with all five flags, gaps filled from the role
    template, so the editor always shows a complete grid.
    """
    require_permission(user, "users", "can_view")
    with db_cursor() as cur:
        cur.execute(
            """SELECT u.plant_id, u.role_id, r.role_name
                 FROM users_master u
                 LEFT JOIN role_master r ON r.role_id = u.role_id
                WHERE u.user_id = %s""",
            (target_user_id,),
        )
        target = cur.fetchone()
        if target is None:
            raise HTTPException(status_code=404, detail="User not found.")
        if not is_global_admin(user) and target["plant_id"] != user.get("plant_id"):
            raise HTTPException(status_code=403, detail="You can only view your own plant's users.")

        cur.execute(
            """SELECT module_name, can_view, can_edit, can_delete,
                      can_acknowledge_alert, can_export
                 FROM user_permission WHERE user_id = %s""",
            (target_user_id,),
        )
        rows = {r["module_name"]: dict(r) for r in cur.fetchall()}
        if target["role_id"] is not None:
            cur.execute(
                """SELECT module_name, can_view, can_edit, can_delete,
                          can_acknowledge_alert, can_export
                     FROM role_permission WHERE role_id = %s""",
                (target["role_id"],),
            )
            for r in cur.fetchall():
                rows.setdefault(r["module_name"], dict(r))

    permissions = {}
    for module in MODULES:
        entry = rows.get(module) or {}
        permissions[module] = {flag: bool(entry.get(flag, False)) for flag in PERM_FLAGS}
    return json_safe({"user_id": target_user_id, "role_name": target["role_name"],
                      "permissions": permissions})


@app.delete("/api/users/{target_user_id}")
def deactivate_user(
    target_user_id: int, request: Request, user: dict = Depends(current_user)
):
    """Deactivate rather than delete.

    alert_log.acknowledged_by and the audit trail reference this row, so history
    must not lose its actor. Deactivating also stops all alert email to them.
    """
    require_permission(user, "users", "can_delete")

    if target_user_id == user["user_id"]:
        raise HTTPException(status_code=400, detail="You cannot deactivate your own account.")

    with db_cursor(commit=True) as cur:
        cur.execute(
            """SELECT u.plant_id, u.bnest_employee_id, r.role_name
                 FROM users_master u
                 LEFT JOIN role_master r ON r.role_id = u.role_id
                WHERE u.user_id = %s""",
            (target_user_id,),
        )
        existing = cur.fetchone()
        if existing is None:
            raise HTTPException(status_code=404, detail="User not found.")

        # Plant IT cannot deactivate a Plant Head; non-admins cannot touch a
        # Super Admin.
        _assert_can_manage_target(user, existing["role_name"])
        if not is_global_admin(user) and existing["plant_id"] != user.get("plant_id"):
            raise HTTPException(status_code=403, detail="You can only deactivate your own plant's users.")

        # Never allow the last active Super Admin to be removed: that would lock
        # everyone out of user and permission administration permanently.
        if existing["role_name"] == "superadmin":
            cur.execute(
                """SELECT COUNT(*) AS n FROM users_master u
                     JOIN role_master r ON r.role_id = u.role_id
                    WHERE r.role_name = 'superadmin' AND u.is_active"""
            )
            if cur.fetchone()["n"] <= 1:
                raise HTTPException(
                    status_code=400, detail="Cannot deactivate the last active Super Admin."
                )

        cur.execute("UPDATE users_master SET is_active = FALSE WHERE user_id = %s", (target_user_id,))
        # Their sessions end immediately rather than staying valid until expiry.
        cur.execute("DELETE FROM user_session WHERE user_id = %s", (target_user_id,))

    record_action(user, "DEACTIVATE_USER", "users", existing["plant_id"],
                  {"user_id": target_user_id, "employee_id": existing["bnest_employee_id"]}, request)
    return {"status": "success", "deactivated_user_id": target_user_id}


# ==========================================================
# 8. CAMERA SECURITY ASSIGNMENTS
#   How an alert reaches "only their 4-5 cameras".
# ==========================================================

@app.get("/api/camera-assignments")
def list_assignments(
    camera_id: Optional[int] = None,
    assigned_user_id: Optional[int] = Query(None, alias="user_id"),
    user: dict = Depends(current_user),
):
    require_permission(user, "cameras", "can_view")
    scope_sql, params = plant_scope_sql(user, "c.plant_id")
    where = [scope_sql, "c.deleted_at IS NULL"]
    if camera_id:
        where.append("a.camera_id = %s")
        params.append(camera_id)
    if assigned_user_id:
        where.append("a.user_id = %s")
        params.append(assigned_user_id)

    with db_cursor() as cur:
        cur.execute(
            f"""SELECT a.*, c.camera_name, p.plant_code,
                       u.full_name AS user_name, u.email AS user_email
                  FROM camera_security_assignment a
                  JOIN camera_master c ON c.camera_id = a.camera_id
                  JOIN plant_master  p ON p.plant_id  = c.plant_id
                  JOIN users_master  u ON u.user_id   = a.user_id
                 WHERE {' AND '.join(where)}
                 ORDER BY p.plant_code, c.camera_name, u.full_name""",
            params,
        )
        return rows_to_json(cur.fetchall())


@app.post("/api/camera-assignments")
def create_assignment(
    payload: AssignmentIn, request: Request, user: dict = Depends(current_user)
):
    require_permission(user, "cameras", "can_edit")

    with db_cursor(commit=True) as cur:
        cur.execute(
            "SELECT plant_id FROM camera_master "
            "WHERE camera_id = %s AND deleted_at IS NULL",
            (payload.camera_id,),
        )
        camera = cur.fetchone()
        if camera is None:
            raise HTTPException(status_code=400, detail="That camera does not exist.")

        cur.execute(
            "SELECT plant_id, is_active FROM users_master WHERE user_id = %s", (payload.user_id,)
        )
        target = cur.fetchone()
        if target is None:
            raise HTTPException(status_code=400, detail="That user does not exist.")
        if not target["is_active"]:
            raise HTTPException(status_code=400, detail="That user is deactivated and would not receive alerts.")

        # A cross-plant assignment would route one plant's alerts to another
        # plant's staff.
        if target["plant_id"] and target["plant_id"] != camera["plant_id"]:
            raise HTTPException(
                status_code=400,
                detail="That user belongs to a different plant than this camera.",
            )
        if not is_global_admin(user) and camera["plant_id"] != user.get("plant_id"):
            raise HTTPException(status_code=403, detail="You can only assign your own plant's cameras.")

        try:
            cur.execute(
                """INSERT INTO camera_security_assignment (camera_id, user_id, shift, is_active)
                   VALUES (%s,%s,%s,%s) RETURNING *""",
                (payload.camera_id, payload.user_id, (payload.shift or "").strip(), payload.is_active),
            )
            row = dict(cur.fetchone())
        except psycopg2.errors.UniqueViolation as exc:
            raise HTTPException(
                status_code=400,
                detail="That user is already assigned to this camera for that shift.",
            ) from exc

    record_action(user, "ASSIGN_CAMERA_SECURITY", "cameras", camera["plant_id"],
                  {"camera_id": payload.camera_id, "user_id": payload.user_id,
                   "shift": payload.shift}, request)
    return json_safe(row)


@app.delete("/api/camera-assignments/{assignment_id}")
def delete_assignment(
    assignment_id: int, request: Request, user: dict = Depends(current_user)
):
    require_permission(user, "cameras", "can_edit")
    with db_cursor(commit=True) as cur:
        cur.execute(
            """SELECT a.camera_id, a.user_id, c.plant_id
                 FROM camera_security_assignment a
                 JOIN camera_master c ON c.camera_id = a.camera_id
                WHERE a.assignment_id = %s""",
            (assignment_id,),
        )
        existing = cur.fetchone()
        if existing is None:
            raise HTTPException(status_code=404, detail="Assignment not found.")
        if not is_global_admin(user) and existing["plant_id"] != user.get("plant_id"):
            raise HTTPException(status_code=403, detail="You can only change your own plant's assignments.")
        cur.execute(
            "DELETE FROM camera_security_assignment WHERE assignment_id = %s", (assignment_id,)
        )

    record_action(user, "UNASSIGN_CAMERA_SECURITY", "cameras", existing["plant_id"],
                  {"camera_id": existing["camera_id"], "user_id": existing["user_id"]}, request)
    return {"status": "success", "deleted_assignment_id": assignment_id}


# ==========================================================
# 9. ALERT TYPES (extensible catalog)
# ==========================================================

@app.get("/api/alert-types")
def list_alert_types(user: dict = Depends(current_user)):
    require_permission(user, "alerts", "can_view")
    with db_cursor() as cur:
        cur.execute("SELECT * FROM alert_type_master ORDER BY alert_type_name")
        types = []
        for row in cur.fetchall():
            entry = dict(row)
            # Surface what the incident logic will actually use, so an operator
            # can see the effective value and not just the blank override.
            entry["effective_dedup_window"] = effective_dedup_window(entry)
            entry["effective_auto_close"] = effective_auto_close(entry)
            types.append(json_safe(entry))
        return types


@app.post("/api/alert-types")
def create_alert_type(
    payload: AlertTypeIn, request: Request, user: dict = Depends(current_user)
):
    require_permission(user, "alerts", "can_edit")
    _validate_choice(payload.severity_level, SEVERITIES, "severity_level")
    # Codes are the contract with the AI service, so keep them canonical.
    code = re.sub(r"\s+", "_", payload.code.strip().upper())

    with db_cursor(commit=True) as cur:
        cur.execute("SELECT 1 FROM alert_type_master WHERE code = %s", (code,))
        if cur.fetchone():
            raise HTTPException(status_code=400, detail=f"Alert type {code!r} already exists.")
        cur.execute(
            """INSERT INTO alert_type_master
                 (code, alert_type_name, severity_level, description, is_active,
                  dedup_window_seconds, auto_close_seconds, renotify_after_seconds)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *""",
            (code, payload.alert_type_name.strip(), payload.severity_level,
             (payload.description or "").strip(), payload.is_active,
             payload.dedup_window_seconds, payload.auto_close_seconds,
             payload.renotify_after_seconds),
        )
        row = dict(cur.fetchone())

    record_action(user, "CREATE_ALERT_TYPE", "alerts", None,
                  {"code": code, "severity": payload.severity_level}, request)
    return json_safe(row)


@app.put("/api/alert-types/{alert_type_id}")
def update_alert_type(
    alert_type_id: int, payload: AlertTypeIn, request: Request,
    user: dict = Depends(current_user),
):
    require_permission(user, "alerts", "can_edit")
    _validate_choice(payload.severity_level, SEVERITIES, "severity_level")
    code = re.sub(r"\s+", "_", payload.code.strip().upper())

    with db_cursor(commit=True) as cur:
        cur.execute(
            """UPDATE alert_type_master
                  SET code=%s, alert_type_name=%s, severity_level=%s, description=%s,
                      is_active=%s, dedup_window_seconds=%s, auto_close_seconds=%s,
                      renotify_after_seconds=%s
                WHERE alert_type_id=%s RETURNING *""",
            (code, payload.alert_type_name.strip(), payload.severity_level,
             (payload.description or "").strip(), payload.is_active,
             payload.dedup_window_seconds, payload.auto_close_seconds,
             payload.renotify_after_seconds, alert_type_id),
        )
        row = cur.fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Alert type not found.")
        row = dict(row)

    record_action(user, "UPDATE_ALERT_TYPE", "alerts", None,
                  {"code": code, "severity": payload.severity_level}, request)
    return json_safe(row)


# ==========================================================
# 9b. PLATE COLOUR MASTER  (Master data -> Plate colors tab)
# ----------------------------------------------------------
# A shared catalog of vehicle plate colours and the direction message each
# carries on the external scrolling display. Editable by Super Admin, Admin,
# Plant Head and Plant IT via the plate_colors permission module.
# ==========================================================

@app.get("/api/plate-colors")
def list_plate_colors(user: dict = Depends(current_user)):
    """The plate-colour catalog, with each colour's direction message."""
    require_permission(user, "plate_colors", "can_view")
    with db_cursor() as cur:
        cur.execute("SELECT * FROM plate_color_master ORDER BY color_name")
        return rows_to_json(cur.fetchall())


@app.post("/api/plate-colors")
def create_plate_color(
    payload: PlateColorIn, request: Request, user: dict = Depends(current_user)
):
    require_permission(user, "plate_colors", "can_edit")
    code = re.sub(r"\s+", "_", payload.color_code.strip().lower())
    with db_cursor(commit=True) as cur:
        cur.execute("SELECT 1 FROM plate_color_master WHERE color_code = %s", (code,))
        if cur.fetchone():
            raise HTTPException(status_code=400, detail=f"Plate color {code!r} already exists.")
        cur.execute(
            """INSERT INTO plate_color_master
                 (color_code, color_name, direction_text, hex_color, is_active)
               VALUES (%s,%s,%s,%s,%s) RETURNING *""",
            (code, payload.color_name.strip(), (payload.direction_text or "").strip(),
             (payload.hex_color or "#888888").strip(), payload.is_active),
        )
        row = dict(cur.fetchone())

    record_action(user, "CREATE_PLATE_COLOR", "plate_colors", None,
                  {"color_code": code}, request)
    return json_safe(row)


@app.put("/api/plate-colors/{plate_color_id}")
def update_plate_color(
    plate_color_id: int, payload: PlateColorIn, request: Request,
    user: dict = Depends(current_user),
):
    require_permission(user, "plate_colors", "can_edit")
    code = re.sub(r"\s+", "_", payload.color_code.strip().lower())
    with db_cursor(commit=True) as cur:
        cur.execute(
            """UPDATE plate_color_master
                  SET color_code=%s, color_name=%s, direction_text=%s, hex_color=%s,
                      is_active=%s, updated_at=NOW()
                WHERE plate_color_id=%s RETURNING *""",
            (code, payload.color_name.strip(), (payload.direction_text or "").strip(),
             (payload.hex_color or "#888888").strip(), payload.is_active, plate_color_id),
        )
        row = cur.fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Plate color not found.")
        row = dict(row)

    record_action(user, "UPDATE_PLATE_COLOR", "plate_colors", None,
                  {"color_code": code}, request)
    return json_safe(row)


# ==========================================================
# 9c. DISPLAY TICKER  (external scrolling display feed)
# ----------------------------------------------------------
# A lightweight read for an external display board that scrolls plate-colour
# direction messages. Authenticated with the same X-API-Key as the detection
# service so a display device is treated as a trusted machine client.
# ==========================================================

@app.get("/api/display/ticker")
def display_ticker(
    limit: int = Query(25, ge=1, le=100),
    client: dict = Depends(require_service_client),
):
    """Recent plate-colour direction messages for an external scrolling display.

    Returns the newest PLATE_COLOR alerts with camera, colour and direction text
    so a display can fetch and scroll them left/right. No email is ever sent for
    these alerts.
    """
    with db_cursor() as cur:
        cur.execute(
            """SELECT a.alert_id, a.detected_at, a.camera_id,
                      c.camera_name, p.plant_name, p.plant_code,
                      a.detection_metadata
                 FROM alert_log a
                 JOIN alert_type_master t ON t.alert_type_id = a.alert_type_id
                 JOIN camera_master c ON c.camera_id = a.camera_id
                 LEFT JOIN plant_master p ON p.plant_id = a.plant_id
                WHERE t.code = 'PLATE_COLOR'
                ORDER BY a.detected_at DESC
                LIMIT %s""",
            (limit,),
        )
        rows = cur.fetchall()

    items = []
    for row in rows:
        md = row.get("detection_metadata") or {}
        if isinstance(md, str):
            try:
                md = json.loads(md)
            except (ValueError, TypeError):
                md = {}
        items.append({
            "alert_id": row["alert_id"],
            "detected_at": row["detected_at"].isoformat() if row.get("detected_at") else None,
            "camera_id": row["camera_id"],
            "camera_name": row.get("camera_name"),
            "plant_name": row.get("plant_name"),
            "plant_code": row.get("plant_code"),
            "color_code": md.get("color_code") or md.get("plate_color_code"),
            "color_name": md.get("color_name"),
            "hex_color": md.get("hex_color") or "#888888",
            "direction_text": md.get("direction_text") or "",
        })
    return {"items": items}


# ==========================================================
# 10. ALERT INGESTION  (called by the external AI detection service)
# ==========================================================

@app.post("/api/alerts/ingest", status_code=status.HTTP_202_ACCEPTED)
def ingest_alerts(
    payload: dict = Body(...),
    background_tasks: BackgroundTasks = None,
    request: Request = None,
    client: dict = Depends(require_service_client),
):
    """Receive detections from the AI service.

    Authenticated with X-API-Key -- never open. An unauthenticated ingestion
    endpoint would let anyone who can reach this host inject fake alerts and
    trigger a mass-email storm to plant heads.

    The work is queued onto a background task so the response returns
    immediately, which is what stops a burst of simultaneous detections (a real
    fire tripping several cameras at once) from blocking the API.

    Accepts either a single detection or {"detections": [...]} for edge boxes
    that buffer.
    """
    # The body is parsed by hand because it accepts two shapes, so Pydantic's
    # error has to be translated into a 422 explicitly. Letting it escape would
    # surface a malformed client payload as a 500 and imply a server fault.
    try:
        if "detections" in payload:
            batch = DetectionBatchIn(**payload)
            detections = [d.model_dump() for d in batch.detections]
        else:
            detections = [DetectionIn(**payload).model_dump()]
    except ValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=[
                {
                    "loc": list(error.get("loc", [])),
                    "msg": error.get("msg", "invalid value"),
                }
                for error in exc.errors()
            ],
        ) from exc

    for detection in detections:
        # A plant-scoped key may only raise alerts for its own site.
        if client.get("plant_id"):
            detection["_restrict_plant_id"] = client["plant_id"]
        background_tasks.add_task(process_detection, detection)

    return {
        "status": "accepted",
        "queued": len(detections),
        "detail": f"{len(detections)} detection(s) accepted for processing.",
    }


# ==========================================================
# 11. ALERTS
# ==========================================================

@app.get("/api/alerts")
def list_alerts(
    plant_id: Optional[int] = None,
    camera_id: Optional[int] = None,
    alert_type_id: Optional[int] = None,
    severity: Optional[str] = None,
    alert_status: Optional[str] = Query(None, alias="status"),
    is_open: Optional[bool] = None,
    unacknowledged: Optional[bool] = None,
    since: Optional[str] = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    user: dict = Depends(current_user),
):
    """The alert feed, scoped to what this user may see.

    Each row is one occurrence, not one detection: repeat detections of the same
    thing were folded into it at ingestion time.
    """
    require_permission(user, "alerts", "can_view")
    scope_sql, params = camera_scope_sql(user, "a.camera_id")
    if scope_sql.startswith("plant_id"):
        scope_sql = scope_sql.replace("plant_id", "a.plant_id", 1)

    where = [scope_sql]
    if plant_id:
        where.append("a.plant_id = %s")
        params.append(plant_id)
    if camera_id:
        where.append("a.camera_id = %s")
        params.append(camera_id)
    if alert_type_id:
        where.append("a.alert_type_id = %s")
        params.append(alert_type_id)
    if severity:
        where.append("t.severity_level = %s")
        params.append(severity)
    if alert_status:
        where.append("a.status = %s")
        params.append(alert_status)
    if is_open is not None:
        where.append("a.is_open = %s")
        params.append(is_open)
    if unacknowledged:
        where.append("a.acknowledged_at IS NULL")
    if since:
        where.append("a.detected_at >= %s")
        params.append(since)

    clause = " AND ".join(where)

    with db_cursor() as cur:
        cur.execute(
            f"""SELECT COUNT(*) AS total
                  FROM alert_log a
                  JOIN alert_type_master t ON t.alert_type_id = a.alert_type_id
                 WHERE {clause}""",
            params,
        )
        total = cur.fetchone()["total"]

        cur.execute(
            f"""SELECT a.*, t.code AS alert_type_code, t.alert_type_name,
                       t.severity_level, c.camera_name, c.location_description,
                       p.plant_code, p.plant_name,
                       ack.full_name AS acknowledged_by_name,
                       (SELECT COUNT(*) FROM notification_log n
                         WHERE n.alert_id = a.alert_id) AS notification_count
                  FROM alert_log a
                  JOIN alert_type_master t ON t.alert_type_id = a.alert_type_id
                  JOIN camera_master     c ON c.camera_id     = a.camera_id
                  JOIN plant_master      p ON p.plant_id      = a.plant_id
                  LEFT JOIN users_master ack ON ack.user_id   = a.acknowledged_by
                 WHERE {clause}
                 ORDER BY a.detected_at DESC
                 LIMIT %s OFFSET %s""",
            params + [limit, offset],
        )
        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "results": rows_to_json(cur.fetchall()),
        }


@app.get("/api/alerts/summary")
def alert_summary(user: dict = Depends(current_user)):
    """Dashboard counts, scoped to what this user may see."""
    require_permission(user, "alerts", "can_view")
    scope_sql, params = camera_scope_sql(user, "a.camera_id")
    if scope_sql.startswith("plant_id"):
        scope_sql = scope_sql.replace("plant_id", "a.plant_id", 1)

    with db_cursor() as cur:
        cur.execute(
            f"""SELECT
                  COUNT(*) AS total,
                  COUNT(*) FILTER (WHERE a.detected_at >= date_trunc('day', NOW())) AS today,
                  COUNT(*) FILTER (WHERE a.is_open) AS open_incidents,
                  COUNT(*) FILTER (WHERE a.acknowledged_at IS NULL) AS unacknowledged,
                  COUNT(*) FILTER (WHERE t.severity_level='critical'
                                     AND a.detected_at >= date_trunc('day', NOW())) AS critical_today,
                  COUNT(*) FILTER (WHERE t.severity_level='high'
                                     AND a.detected_at >= date_trunc('day', NOW())) AS high_today,
                  COUNT(*) FILTER (WHERE t.severity_level='medium'
                                     AND a.detected_at >= date_trunc('day', NOW())) AS medium_today,
                  COUNT(*) FILTER (WHERE t.severity_level='low'
                                     AND a.detected_at >= date_trunc('day', NOW())) AS low_today
                FROM alert_log a
                JOIN alert_type_master t ON t.alert_type_id = a.alert_type_id
               WHERE {scope_sql}""",
            params,
        )
        counts = dict(cur.fetchone())

        # Camera health for the same scope.
        cam_sql, cam_params = camera_scope_sql(user, "c.camera_id")
        if cam_sql.startswith("plant_id"):
            cam_sql = cam_sql.replace("plant_id", "c.plant_id", 1)
        cur.execute(
            f"""SELECT COUNT(*) AS total_cameras,
                       COUNT(*) FILTER (WHERE c.last_stream_status='offline') AS cameras_offline,
                       COUNT(*) FILTER (WHERE c.last_stream_status='online')  AS cameras_online
                  FROM camera_master c
                 WHERE {cam_sql} AND c.deleted_at IS NULL""",
            cam_params,
        )
        counts.update(dict(cur.fetchone()))

    counts["generated_at"] = utcnow()
    return json_safe(counts)


@app.get("/api/alerts/analytics")
def alert_analytics(user: dict = Depends(current_user)):
    """Per-feature alert breakdown plus daily / weekly / monthly trend series,
    scoped to what this user may see.

    Powers the dashboard: one "circle" per alert type (feature) with its current
    counts, and a bar-chart trend for each feature (and an overall roll-up) over
    the last 30 days / 12 weeks / 12 months.
    """
    require_permission(user, "alerts", "can_view")

    scope_sql, scope_params = camera_scope_sql(user, "a.camera_id")
    if scope_sql.startswith("plant_id"):
        scope_sql = scope_sql.replace("plant_id", "a.plant_id", 1)

    def _series(cur, unit: str, count: int):
        """Return (labels, grid) for `count` evenly spaced buckets ending at the
        current one. `grid` maps (alert_type_id, label) -> count.

        `unit` is one of the fixed strings 'day' / 'week' / 'month' (never user
        input), so interpolating it into the SQL is safe.
        """
        back = f"{count - 1} {unit}s"          # e.g. "29 days", "11 weeks"
        step = f"1 {unit}"
        # Bucket spine straight from the DB, so labels line up exactly with the
        # truncated detected_at values below regardless of server time zone.
        cur.execute(
            f"""SELECT to_char(gs.bucket, 'YYYY-MM-DD') AS label
                  FROM generate_series(
                         date_trunc('{unit}', NOW()) - interval '{back}',
                         date_trunc('{unit}', NOW()),
                         interval '{step}') AS gs(bucket)
                 ORDER BY gs.bucket"""
        )
        labels = [r["label"] for r in cur.fetchall()]
        cur.execute(
            f"""SELECT a.alert_type_id AS tid,
                       to_char(date_trunc('{unit}', a.detected_at), 'YYYY-MM-DD') AS label,
                       COUNT(*) AS c
                  FROM alert_log a
                 WHERE {scope_sql}
                   AND a.detected_at >= date_trunc('{unit}', NOW()) - interval '{back}'
                 GROUP BY 1, 2""",
            list(scope_params),
        )
        grid = {(r["tid"], r["label"]): r["c"] for r in cur.fetchall()}
        return labels, grid

    with db_cursor() as cur:
        # Per-type aggregate counts. LEFT JOIN so a feature with zero alerts
        # still appears (as a zeroed circle). The scope predicate lives in the
        # ON clause so it cannot turn the outer join back into an inner one.
        cur.execute(
            f"""SELECT t.alert_type_id AS tid, t.code, t.alert_type_name AS name,
                       t.severity_level AS severity,
                       COUNT(a.alert_id) AS total,
                       COUNT(a.alert_id) FILTER (
                         WHERE a.detected_at >= date_trunc('day', NOW())) AS today,
                       COUNT(a.alert_id) FILTER (
                         WHERE a.detected_at >= date_trunc('day', NOW()) - interval '6 days') AS week,
                       COUNT(a.alert_id) FILTER (
                         WHERE a.detected_at >= date_trunc('day', NOW()) - interval '29 days') AS month,
                       COUNT(a.alert_id) FILTER (WHERE a.is_open) AS open_count,
                       COUNT(a.alert_id) FILTER (WHERE a.acknowledged_at IS NULL) AS unacknowledged
                  FROM alert_type_master t
                  LEFT JOIN alert_log a
                         ON a.alert_type_id = t.alert_type_id AND {scope_sql}
                 WHERE t.is_active
                 GROUP BY t.alert_type_id, t.code, t.alert_type_name, t.severity_level
                 ORDER BY total DESC, name""",
            list(scope_params),
        )
        type_rows = [dict(r) for r in cur.fetchall()]

        daily_labels, daily_grid = _series(cur, "day", 30)
        weekly_labels, weekly_grid = _series(cur, "week", 12)
        monthly_labels, monthly_grid = _series(cur, "month", 12)

    def pick(grid, tid, labels):
        return [int(grid.get((tid, lbl), 0)) for lbl in labels]

    types = []
    overall_daily = [0] * len(daily_labels)
    overall_weekly = [0] * len(weekly_labels)
    overall_monthly = [0] * len(monthly_labels)
    for r in type_rows:
        tid = r["tid"]
        d = pick(daily_grid, tid, daily_labels)
        w = pick(weekly_grid, tid, weekly_labels)
        m = pick(monthly_grid, tid, monthly_labels)
        for i, v in enumerate(d):
            overall_daily[i] += v
        for i, v in enumerate(w):
            overall_weekly[i] += v
        for i, v in enumerate(m):
            overall_monthly[i] += v
        types.append({
            "alert_type_id": tid,
            "code": r["code"],
            "name": r["name"],
            "severity": r["severity"],
            "total": int(r["total"]),
            "today": int(r["today"]),
            "week": int(r["week"]),
            "month": int(r["month"]),
            "open": int(r["open_count"]),
            "unacknowledged": int(r["unacknowledged"]),
            "daily": d,
            "weekly": w,
            "monthly": m,
        })

    return {
        "generated_at": json_safe(utcnow()),
        "daily_labels": daily_labels,
        "weekly_labels": weekly_labels,
        "monthly_labels": monthly_labels,
        "types": types,
        "overall": {
            "daily": overall_daily,
            "weekly": overall_weekly,
            "monthly": overall_monthly,
        },
    }


@app.get("/api/alerts/{alert_id}")
def get_alert(alert_id: int, user: dict = Depends(current_user)):
    """One alert in full, including everything the AI service reported."""
    require_permission(user, "alerts", "can_view")
    scope_sql, params = camera_scope_sql(user, "a.camera_id")
    if scope_sql.startswith("plant_id"):
        scope_sql = scope_sql.replace("plant_id", "a.plant_id", 1)

    with db_cursor() as cur:
        cur.execute(
            f"""SELECT a.*, t.code AS alert_type_code, t.alert_type_name,
                       t.severity_level, t.renotify_after_seconds,
                       c.camera_name, c.location_description, c.camera_code,
                       p.plant_code, p.plant_name,
                       ack.full_name AS acknowledged_by_name
                  FROM alert_log a
                  JOIN alert_type_master t ON t.alert_type_id = a.alert_type_id
                  JOIN camera_master     c ON c.camera_id     = a.camera_id
                  JOIN plant_master      p ON p.plant_id      = a.plant_id
                  LEFT JOIN users_master ack ON ack.user_id   = a.acknowledged_by
                 WHERE a.alert_id = %s AND {scope_sql}""",
            [alert_id] + params,
        )
        row = cur.fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Alert not found.")
        alert = dict(row)

        # How long the condition persisted.
        end = alert.get("closed_at") or alert.get("last_seen_at")
        if end and alert.get("detected_at"):
            alert["duration_seconds"] = max(0.0, (end - alert["detected_at"]).total_seconds())
        else:
            alert["duration_seconds"] = 0.0

        cur.execute(
            """SELECT n.*, u.full_name AS recipient_name
                 FROM notification_log n
                 LEFT JOIN users_master u ON u.user_id = n.sent_to_user_id
                WHERE n.alert_id = %s ORDER BY n.created_at""",
            (alert_id,),
        )
        alert["notifications"] = rows_to_json(cur.fetchall())

    return json_safe(alert)


@app.post("/api/alerts/{alert_id}/acknowledge")
def acknowledge_alert(
    alert_id: int, payload: AcknowledgeIn, request: Request,
    user: dict = Depends(current_user),
):
    """Acknowledge, take on, resolve or dismiss an alert.

    Gated on can_acknowledge_alert rather than can_edit: a guard should be able
    to acknowledge what they see without being able to modify alert records.
    """
    require_permission(user, "alerts", "can_acknowledge_alert")

    allowed = ("acknowledged", "in_progress", "resolved", "false_positive")
    _validate_choice(payload.status, allowed, "status")

    scope_sql, params = camera_scope_sql(user, "camera_id")
    if scope_sql.startswith("plant_id"):
        scope_sql = scope_sql.replace("plant_id", "plant_id", 1)

    with db_cursor(commit=True) as cur:
        cur.execute(
            f"""SELECT alert_id, plant_id, acknowledged_at
                  FROM alert_log WHERE alert_id = %s AND {scope_sql}""",
            [alert_id] + params,
        )
        existing = cur.fetchone()
        if existing is None:
            raise HTTPException(status_code=404, detail="Alert not found.")

        note = (payload.note or "").strip()[:1000]

        # Keep the first responder: a later status change must not overwrite who
        # originally picked it up.
        if existing["acknowledged_at"] is None:
            ack_sql = "acknowledged_by = %s, acknowledged_at = NOW(),"
            ack_params = [user["user_id"]]
        else:
            ack_sql = ""
            ack_params = []

        # Resolving or dismissing also ends the incident, so lingering
        # detections cannot keep it alive.
        close_sql = ""
        if payload.status in ("resolved", "false_positive"):
            close_sql = "is_open = FALSE, closed_at = NOW(),"

        cur.execute(
            f"""UPDATE alert_log
                   SET status = %s,
                       {ack_sql}
                       {close_sql}
                       resolution_note = CASE WHEN %s <> '' THEN %s ELSE resolution_note END
                 WHERE alert_id = %s
             RETURNING alert_id, status, is_open, acknowledged_at""",
            [payload.status] + ack_params + [note, note, alert_id],
        )
        row = dict(cur.fetchone())

    record_action(user, f"ALERT_{payload.status.upper()}", "alerts",
                  existing["plant_id"], {"alert_id": alert_id, "note": note}, request)
    return json_safe(row)


@app.get("/api/notifications")
def list_notifications(
    notification_status: Optional[str] = Query(None, alias="status"),
    alert_id: Optional[int] = None,
    limit: int = Query(100, ge=1, le=500),
    user: dict = Depends(current_user),
):
    """Notification audit trail: did the email actually go out?"""
    require_permission(user, "reports", "can_view")
    scope_sql, params = plant_scope_sql(user, "a.plant_id")
    where = [scope_sql]
    if notification_status:
        where.append("n.status = %s")
        params.append(notification_status)
    if alert_id:
        where.append("n.alert_id = %s")
        params.append(alert_id)

    with db_cursor() as cur:
        cur.execute(
            f"""SELECT n.*, u.full_name AS recipient_name, a.plant_id,
                       t.alert_type_name, p.plant_code
                  FROM notification_log n
                  JOIN alert_log a ON a.alert_id = n.alert_id
                  JOIN alert_type_master t ON t.alert_type_id = a.alert_type_id
                  JOIN plant_master p ON p.plant_id = a.plant_id
                  LEFT JOIN users_master u ON u.user_id = n.sent_to_user_id
                 WHERE {' AND '.join(where)}
                 ORDER BY n.created_at DESC
                 LIMIT %s""",
            params + [limit],
        )
        return rows_to_json(cur.fetchall())


# ==========================================================
# 12. AUDIT TRAIL
# ==========================================================

@app.get("/api/audit-logs")
def list_audit_logs(
    action: Optional[str] = None,
    module: Optional[str] = None,
    limit: int = Query(200, ge=1, le=1000),
    user: dict = Depends(current_user),
):
    """Who did what, scoped by plant. Read-only with no write path anywhere in
    the API: an audit trail that can be edited is not an audit trail."""
    require_permission(user, "reports", "can_view")
    scope_sql, params = plant_scope_sql(user, "l.plant_id")
    # Plant-less entries (logins, role changes) are visible to Super Admin only,
    # which the scope_sql already handles for non-admins.
    where = [scope_sql if scope_sql != "TRUE" else "TRUE"]
    if action:
        where.append("l.action = %s")
        params.append(action)
    if module:
        where.append("l.module = %s")
        params.append(module)

    with db_cursor() as cur:
        cur.execute(
            f"""SELECT l.*, p.plant_code
                  FROM plant_logs l
                  LEFT JOIN plant_master p ON p.plant_id = l.plant_id
                 WHERE {' AND '.join(where)}
                 ORDER BY l.timestamp DESC
                 LIMIT %s""",
            params + [limit],
        )
        return rows_to_json(cur.fetchall())


# ==========================================================
# 13. RECORDING
# ----------------------------------------------------------
# The recording worker (recorder.py) runs as a separate process and writes
# MP4 segments. This section exposes the control plane: start/stop per
# camera, bulk operations, file listing, in-browser streaming and download.
# ==========================================================

def _recording_dir(camera_id: int, date_str: str) -> str:
    """Return the directory path for one camera on one date."""
    return os.path.join(RECORDING_DIR, str(camera_id), date_str)


def _has_moov_atom(path: str) -> bool:
    """Return True if the MP4 at `path` has a readable `moov` atom near the start.

    recorder.py writes fragmented MP4 (movflags=+frag_keyframe+empty_moov),
    so a valid, playable segment carries its `moov` atom at the very front of
    the file — right after `ftyp`. Segments that lack it are either corrupt or
    were written by the old (broken) recorder that only wrote `moov` on a clean
    finalization; those are unplayable and must be hidden from the timeline.

    We scan the first 256 KB rather than a tiny header slice so a segment that
    carries a few media fragments ahead of its metadata is still recognised.
    """
    try:
        with open(path, "rb") as fp:
            return b"moov" in fp.read(262144)
    except OSError:
        return False


def _list_recording_files(camera_id: int, date_str: str) -> list:
    """Return sorted, playable MP4 segment filenames for a camera/date.

    Filters out zero-byte files and corrupt/in-progress segments that have no
    `moov` atom (see _has_moov_atom) so the NVR timeline only ever offers
    segments the browser can actually play.
    """
    d = _recording_dir(camera_id, date_str)
    if not os.path.isdir(d):
        return []
    valid = []
    for f in os.listdir(d):
        if not f.lower().endswith(".mp4"):
            continue
        path = os.path.join(d, f)
        try:
            if not os.path.isfile(path) or os.path.getsize(path) == 0:
                continue
        except OSError:
            continue
        if _has_moov_atom(path):
            valid.append(f)
    return sorted(valid)


def _safe_recording_path(camera_id: int, date_str: str, filename: str) -> Optional[str]:
    """Validate and return an absolute path; None if unsafe or not found."""
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date_str or ""):
        return None
    if not re.fullmatch(r"[A-Za-z0-9_\-]+\.mp4", filename or ""):
        return None
    path = os.path.join(_recording_dir(camera_id, date_str), filename)
    if not os.path.isfile(path):
        return None
    return path


@app.get("/api/recordings/cameras")
def list_recording_cameras(user: dict = Depends(current_user)):
    """All cameras with their recording on/off state and config.

    Used by both the UI (Recording tab) and recorder.py (to know which cameras
    to record). recorder.py authenticates with the same INGEST_API_KEY.
    """
    require_permission(user, "cameras", "can_view")
    scope_sql, params = camera_scope_sql(user, "c.camera_id")

    with db_cursor() as cur:
        cur.execute(
            f"""SELECT c.camera_id, c.camera_name, c.camera_code, c.rtsp_url,
                       c.plant_id, c.status, c.last_stream_status, c.connection_type,
                       p.plant_name, p.plant_code,
                       COALESCE(rc.is_recording, FALSE)      AS is_recording,
                       COALESCE(rc.retention_days, {RECORDING_DEFAULT_RETENTION_DAYS}) AS retention_days,
                       COALESCE(rc.segment_minutes, {RECORDING_SEGMENT_MINUTES}) AS segment_minutes,
                       rc.storage_path, rc.enabled_at
                  FROM camera_master c
                  JOIN plant_master p ON p.plant_id = c.plant_id
                  LEFT JOIN recording_config rc ON rc.camera_id = c.camera_id
                 WHERE {scope_sql} AND c.deleted_at IS NULL
                 ORDER BY p.plant_code, c.camera_name""",
            params,
        )
        cameras = []
        for row in cur.fetchall():
            cam = dict(row)
            cam["rtsp_url_masked"] = mask_rtsp(cam.pop("rtsp_url", ""))
            cameras.append(json_safe(cam))
    return cameras


@app.get("/api/recordings/worker-config")
def recording_worker_config(client: dict = Depends(require_service_client)):
    """Feed the recording worker the full list of cameras to record.

    Returns only cameras with is_recording=TRUE, including their credentialed
    RTSP URLs. Authenticated by X-API-Key exactly like /api/detection/config.
    """
    restrict_plant_id = client.get("plant_id")
    where = ["c.status = 'active'", "c.deleted_at IS NULL", "rc.is_recording = TRUE"]
    params: list = []
    if restrict_plant_id:
        where.append("c.plant_id = %s")
        params.append(restrict_plant_id)

    with db_cursor() as cur:
        cur.execute(
            f"""SELECT c.camera_id, c.camera_code, c.camera_name, c.rtsp_url,
                       rc.retention_days, rc.segment_minutes,
                       COALESCE(rc.storage_path, '') AS storage_path
                  FROM camera_master c
                  JOIN recording_config rc ON rc.camera_id = c.camera_id
                 WHERE {' AND '.join(where)}
                 ORDER BY c.camera_id""",
            params,
        )
        return {"cameras": rows_to_json(cur.fetchall()),
                "recording_dir": RECORDING_DIR,
                "segment_minutes": RECORDING_SEGMENT_MINUTES}


@app.post("/api/recordings/{camera_id}/start")
def start_recording(
    camera_id: int, payload: RecordingStartIn,
    request: Request, user: dict = Depends(current_user),
):
    """Enable 24/7 recording for one camera."""
    require_permission(user, "cameras", "can_edit")
    with db_cursor(commit=True) as cur:
        cam = _camera_in_scope(cur, camera_id, user)
        storage = (payload.storage_path or "").strip() or None
        cur.execute(
            """INSERT INTO recording_config
                 (camera_id, is_recording, retention_days, segment_minutes,
                  storage_path, enabled_by, enabled_at, updated_at)
               VALUES (%s, TRUE, %s, %s, %s, %s, NOW(), NOW())
               ON CONFLICT (camera_id) DO UPDATE SET
                 is_recording    = TRUE,
                 retention_days  = EXCLUDED.retention_days,
                 segment_minutes = EXCLUDED.segment_minutes,
                 storage_path    = EXCLUDED.storage_path,
                 enabled_by      = EXCLUDED.enabled_by,
                 enabled_at      = NOW(),
                 updated_at      = NOW()
               RETURNING *""",
            (camera_id, payload.retention_days, payload.segment_minutes,
             storage, user["user_id"]),
        )
        row = dict(cur.fetchone())
    record_action(user, "START_RECORDING", "cameras", cam["plant_id"],
                  {"camera_id": camera_id, "retention_days": payload.retention_days}, request)
    return json_safe(row)


@app.post("/api/recordings/{camera_id}/stop")
def stop_recording(
    camera_id: int, request: Request, user: dict = Depends(current_user),
):
    """Disable recording for one camera."""
    require_permission(user, "cameras", "can_edit")
    with db_cursor(commit=True) as cur:
        cam = _camera_in_scope(cur, camera_id, user)
        cur.execute(
            """INSERT INTO recording_config (camera_id, is_recording, updated_at)
               VALUES (%s, FALSE, NOW())
               ON CONFLICT (camera_id) DO UPDATE SET
                 is_recording = FALSE, updated_at = NOW()
               RETURNING *""",
            (camera_id,),
        )
        row = dict(cur.fetchone())
    record_action(user, "STOP_RECORDING", "cameras", cam["plant_id"],
                  {"camera_id": camera_id}, request)
    return json_safe(row)


@app.post("/api/recordings/bulk")
def bulk_recording(
    payload: BulkRecordingIn, request: Request, user: dict = Depends(current_user),
):
    """Start or stop recording for multiple cameras at once."""
    require_permission(user, "cameras", "can_edit")
    results = []
    with db_cursor(commit=True) as cur:
        for cam_id in payload.camera_ids:
            try:
                cam = _camera_in_scope(cur, cam_id, user)
            except HTTPException:
                results.append({"camera_id": cam_id, "status": "error",
                                 "detail": "Not found or not in scope"})
                continue
            if payload.action == "start":
                cur.execute(
                    """INSERT INTO recording_config
                         (camera_id, is_recording, retention_days, segment_minutes,
                          enabled_by, enabled_at, updated_at)
                       VALUES (%s, TRUE, %s, %s, %s, NOW(), NOW())
                       ON CONFLICT (camera_id) DO UPDATE SET
                         is_recording = TRUE, retention_days = EXCLUDED.retention_days,
                         segment_minutes = EXCLUDED.segment_minutes,
                         enabled_by = EXCLUDED.enabled_by,
                         enabled_at = NOW(), updated_at = NOW()""",
                    (cam_id, payload.retention_days, payload.segment_minutes, user["user_id"]),
                )
            else:
                cur.execute(
                    """INSERT INTO recording_config (camera_id, is_recording, updated_at)
                       VALUES (%s, FALSE, NOW())
                       ON CONFLICT (camera_id) DO UPDATE SET
                         is_recording = FALSE, updated_at = NOW()""",
                    (cam_id,),
                )
            results.append({"camera_id": cam_id, "status": "ok",
                             "action": payload.action})
            record_action(user, f"BULK_RECORDING_{payload.action.upper()}", "cameras",
                          cam.get("plant_id"), {"camera_id": cam_id}, request)
    return {"results": results}


@app.get("/api/recordings/dates")
def list_recording_dates(
    camera_id: int = Query(...),
    user: dict = Depends(current_user),
):
    """Return dates for which at least one recording segment exists."""
    require_permission(user, "cameras", "can_view")
    with db_cursor() as cur:
        _camera_in_scope(cur, camera_id, user)
    cam_dir = os.path.join(RECORDING_DIR, str(camera_id))
    if not os.path.isdir(cam_dir):
        return {"camera_id": camera_id, "dates": []}
    dates = sorted(
        d for d in os.listdir(cam_dir)
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", d)
        and os.path.isdir(os.path.join(cam_dir, d))
        and any(f.endswith(".mp4") for f in os.listdir(os.path.join(cam_dir, d)))
    )
    return {"camera_id": camera_id, "dates": dates}


@app.get("/api/recordings/files")
def list_recording_files(
    camera_id: int = Query(...),
    date: str = Query(...),
    user: dict = Depends(current_user),
):
    """List MP4 segment files for one camera on one date.

    Each item includes start_time, duration_seconds (from filename pattern
    HH-MM-SS.mp4), size_bytes, and the stream/download URLs so the browser
    can build the NVR timeline without further requests.
    """
    require_permission(user, "cameras", "can_view")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
        raise HTTPException(status_code=400, detail="date must be YYYY-MM-DD.")
    with db_cursor() as cur:
        _camera_in_scope(cur, camera_id, user)

    files = _list_recording_files(camera_id, date)
    result = []
    for fname in files:
        path = os.path.join(_recording_dir(camera_id, date), fname)
        stat = os.stat(path)
        # Filename is like 14-30-00.mp4 → start time 14:30:00
        stem = os.path.splitext(fname)[0]
        parts = stem.split("-")
        try:
            h, m, s = int(parts[0]), int(parts[1]), int(parts[2])
            start_seconds = h * 3600 + m * 60 + s
        except (IndexError, ValueError):
            start_seconds = 0
        result.append({
            "filename": fname,
            "start_seconds": start_seconds,
            "start_time": f"{parts[0]}:{parts[1]}:{parts[2]}" if len(parts) >= 3 else stem,
            "size_bytes": stat.st_size,
            "stream_url": f"/api/recordings/stream/{camera_id}/{date}/{fname}",
            "download_url": f"/api/recordings/download/{camera_id}/{date}/{fname}",
        })
    return {"camera_id": camera_id, "date": date, "files": result}


@app.get("/api/recordings/stream/{camera_id}/{date}/{filename}")
def stream_recording(
    camera_id: int, date: str, filename: str,
    request: Request, user: dict = Depends(current_user),
):
    """Serve an MP4 segment for in-browser playback with range-request support.

    Range requests are essential for the HTML5 video scrubber to seek within
    a file without downloading the whole thing first.
    """
    require_permission(user, "cameras", "can_view")
    with db_cursor() as cur:
        _camera_in_scope(cur, camera_id, user)

    path = _safe_recording_path(camera_id, date, filename)
    if path is None:
        raise HTTPException(status_code=404, detail="Recording not found.")

    file_size = os.path.getsize(path)
    range_header = request.headers.get("range")
    if range_header:
        # Parse "bytes=start-end"
        try:
            byte_range = range_header.replace("bytes=", "").split("-")
            start = int(byte_range[0])
            end = int(byte_range[1]) if byte_range[1] else file_size - 1
        except (ValueError, IndexError):
            start, end = 0, file_size - 1
        end = min(end, file_size - 1)
        chunk_size = end - start + 1

        def _range_gen():
            with open(path, "rb") as fh:
                fh.seek(start)
                remaining = chunk_size
                while remaining > 0:
                    data = fh.read(min(65536, remaining))
                    if not data:
                        break
                    remaining -= len(data)
                    yield data

        return StreamingResponse(
            _range_gen(),
            status_code=206,
            media_type="video/mp4",
            headers={
                "Content-Range": f"bytes {start}-{end}/{file_size}",
                "Accept-Ranges": "bytes",
                "Content-Length": str(chunk_size),
                "Cache-Control": "no-cache",
            },
        )

    return FileResponse(path, media_type="video/mp4",
                        headers={"Accept-Ranges": "bytes",
                                 "Content-Length": str(file_size)})


@app.get("/api/recordings/download/{camera_id}/{date}/{filename}")
def download_recording(
    camera_id: int, date: str, filename: str,
    user: dict = Depends(current_user),
):
    """Force-download an MP4 segment."""
    require_permission(user, "cameras", "can_view")
    with db_cursor() as cur:
        _camera_in_scope(cur, camera_id, user)

    path = _safe_recording_path(camera_id, date, filename)
    if path is None:
        raise HTTPException(status_code=404, detail="Recording not found.")

    safe_name = f"cam{camera_id}_{date}_{filename}"
    return FileResponse(
        path,
        media_type="video/mp4",
        filename=safe_name,
        headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
    )


@app.get("/api/recordings/storage-info")
def recording_storage_info(user: dict = Depends(current_user)):
    """Return total and per-camera recording storage usage."""
    require_permission(user, "cameras", "can_view")
    if not os.path.isdir(RECORDING_DIR):
        return {"total_bytes": 0, "cameras": [], "recording_dir": RECORDING_DIR}

    total = 0
    cameras_info = []
    for cam_dir in os.listdir(RECORDING_DIR):
        cam_path = os.path.join(RECORDING_DIR, cam_dir)
        if not os.path.isdir(cam_path) or not cam_dir.isdigit():
            continue
        cam_bytes = 0
        for root, _, files in os.walk(cam_path):
            for f in files:
                if f.endswith(".mp4"):
                    try:
                        cam_bytes += os.path.getsize(os.path.join(root, f))
                    except OSError:
                        pass
        total += cam_bytes
        cameras_info.append({"camera_id": int(cam_dir), "bytes": cam_bytes})

    cameras_info.sort(key=lambda x: x["bytes"], reverse=True)
    return {"total_bytes": total, "cameras": cameras_info,
            "recording_dir": RECORDING_DIR}


# ==========================================================
# 14. CAMERA CONFIG (direct-connect / network discovery)
# ----------------------------------------------------------
# Cameras plugged directly into the CPU via switch+cable.
# The background scanner periodically scans the CAMERA_SUBNET for new MAC
# addresses. When a new device appears a record is created in direct_camera
# with status='discovered'. The user is then prompted in the UI to assign
# an IP (via ONVIF) and optionally add the device as a camera_master row.
# ==========================================================

# --- Non-ONVIF RTSP URL patterns for popular brands (hardcoded) ----------
NON_ONVIF_RTSP_PATTERNS = {
    "Hikvision":    "rtsp://{user}:{password}@{ip}:{port}/Streaming/Channels/101",
    "Dahua":        "rtsp://{user}:{password}@{ip}:{port}/cam/realmonitor?channel=1&subtype=0",
    "CP Plus":      "rtsp://{user}:{password}@{ip}:{port}/stream1",
    "Reolink":      "rtsp://{user}:{password}@{ip}:{port}/h264Preview_01_main",
    "Amcrest":      "rtsp://{user}:{password}@{ip}:{port}/cam/realmonitor?channel=1&subtype=0",
    "Axis":         "rtsp://{user}:{password}@{ip}:{port}/axis-media/media.amp",
    "Bosch":        "rtsp://{user}:{password}@{ip}:{port}/video",
    "Hanwha/Samsung": "rtsp://{user}:{password}@{ip}:{port}/profile1/media.smp",
    "Uniview":      "rtsp://{user}:{password}@{ip}:{port}/media/video1",
    "Vivotek":      "rtsp://{user}:{password}@{ip}:{port}/live.sdp",
    "Foscam":       "rtsp://{user}:{password}@{ip}:{port}/videoMain",
    "Grandstream":  "rtsp://{user}:{password}@{ip}:{port}/medias/stream0",
    "TVT":          "rtsp://{user}:{password}@{ip}:{port}/stream0",
    "Provision-ISR":"rtsp://{user}:{password}@{ip}:{port}/ch01.264",
    "Generic/Other":"rtsp://{user}:{password}@{ip}:{port}/stream1",
}

# In-memory store of newly discovered devices pending user action.
# Maps mac_address -> discovery timestamp. The scheduler updates this.
_pending_devices: dict = {}       # mac -> {"ip": ..., "vendor": ..., "ts": ...}
_scan_lock = threading.Lock()

# --- Camera OUI filter ---------------------------------------------------
# When True, the pending-device popup only shows devices whose MAC OUI matches
# a known camera vendor. This stops PCs, printers and other network devices
# from flooding the Camera Config page with irrelevant popups.
# Set CAMERA_OUI_FILTER=false in .env to see ALL subnet devices.
CAMERA_OUI_FILTER = _env_bool("CAMERA_OUI_FILTER", True)

# Optional comma-separated allowlist of exact MAC addresses (lowercase, colon-
# separated) that should ALWAYS be treated as cameras regardless of OUI.
# Example: CAMERA_MAC_ALLOWLIST=d3:38:a8:41:cc:5a,00:12:ab:cd:ef:01
_CAMERA_MAC_ALLOWLIST_RAW = _env("CAMERA_MAC_ALLOWLIST", "")
CAMERA_MAC_ALLOWLIST: set = {
    m.strip().lower()
    for m in _CAMERA_MAC_ALLOWLIST_RAW.split(",")
    if m.strip()
}

# Known camera OUIs (first 6 hex chars of MAC, uppercase, no separators).
# Covers all major brands. Add more here or use CAMERA_MAC_ALLOWLIST for
# cameras whose OUI is not in this table.
CAMERA_OUI_TABLE: dict = {
    # Hikvision
    "3C0754": "Hikvision", "C0F893": "Hikvision", "1C8755": "Hikvision",
    "482C6A": "Hikvision", "B44E9A": "Hikvision", "349723": "Hikvision",
    "9C8ECD": "Hikvision", "BC4E84": "Hikvision", "4C11AE": "Hikvision",
    "E06995": "Hikvision", "24285D": "Hikvision", "703A77": "Hikvision",
    "F0BAE7": "Hikvision", "686382": "Hikvision", "08F1EA": "Hikvision",
    # Dahua
    "305A3A": "Dahua",     "E0509A": "Dahua",     "14B718": "Dahua",
    "4457AD": "Dahua",     "90D7EB": "Dahua",     "083A88": "Dahua",
    "24B2FE": "Dahua",
    # CP Plus (CPPLUS / Aditya Infotech)
    "08F1EA": "CP Plus",   "D338A8": "CP Plus",   "7417EB": "CP Plus",
    "00E091": "CP Plus",   "B4C9B9": "CP Plus",   "F82097": "CP Plus",
    "703A5D": "CP Plus",   "84E342": "CP Plus",
    # Axis
    "000626": "Axis",      "ACCC8E": "Axis",       "00408C": "Axis",
    "B8A44E": "Axis",      "0023C1": "Axis",
    # Bosch / Bosch Security
    "00D0F8": "Bosch",     "7085C2": "Bosch",
    # Reolink
    "1CAAE5": "Reolink",   "EC7118": "Reolink",   "108C4E": "Reolink",
    # Amcrest / Dahua OEM
    "9C8ECD": "Amcrest",
    # Hanwha/Samsung Techwin
    "000E8F": "Hanwha",    "7441C4": "Hanwha",    "000ED9": "Hanwha",
    # Uniview
    "9440EE": "Uniview",   "248A07": "Uniview",
    # Vivotek
    "000457": "Vivotek",   "0002D1": "Vivotek",
    # Grandstream
    "000B82": "Grandstream","C074AD": "Grandstream",
    # TVT / Provision-ISR
    "78549F": "TVT",        "10988A": "TVT",
    # Foscam
    "C4029F": "Foscam",    "9057D3": "Foscam",
}


def _mac_vendor(mac: str) -> str:
    """Return vendor string from OUI. 'Unknown' for non-camera devices."""
    oui = mac.replace(":", "").replace("-", "").upper()[:6]
    return CAMERA_OUI_TABLE.get(oui, "Unknown")


def _is_camera_mac(mac: str) -> bool:
    """Return True if this MAC belongs to a known camera vendor or is allowlisted."""
    if mac.lower() in CAMERA_MAC_ALLOWLIST:
        return True
    oui = mac.replace(":", "").replace("-", "").upper()[:6]
    return oui in CAMERA_OUI_TABLE


def _scan_subnet_once() -> list:
    """Ping-sweep CAMERA_SUBNET and all CAMERA_DISCOVERY_SUBNETS.

    Returns [{ip, mac, vendor, is_camera, subnet}, ...].

    Two subnets are scanned by default:
      1. CAMERA_SUBNET (10.10.3.0/26)  — cameras already on the target network
      2. CAMERA_DISCOVERY_SUBNETS (192.168.1.0/24 by default) — cameras still
         on their factory-default IP (CP Plus ships at 192.168.1.188)

    Uses the ARP table after a parallel ping sweep (no raw sockets needed).
    Works on both Windows and Linux without admin privileges.
    """
    import concurrent.futures
    import platform

    is_windows = platform.system().lower() == "windows"

    # Build the full list of hosts to probe across all subnets.
    all_hosts: list = []

    # Primary subnet with range limits
    try:
        primary_net   = ipaddress.IPv4Network(CAMERA_SUBNET, strict=False)
        try:
            start_ip = ipaddress.IPv4Address(CAMERA_IP_SCAN_START)
            end_ip   = ipaddress.IPv4Address(CAMERA_IP_SCAN_END)
        except ValueError:
            start_ip = primary_net.network_address + 1
            end_ip   = primary_net.broadcast_address - 1
        for h in primary_net.hosts():
            if start_ip <= h <= end_ip and str(h) != SERVER_HOST_IP:
                all_hosts.append(str(h))
    except ValueError:
        logger.warning("Invalid CAMERA_SUBNET %s — skipping primary scan", CAMERA_SUBNET)

    # Discovery subnets — scan the full usable range (cameras at factory defaults)
    for cidr in CAMERA_DISCOVERY_SUBNETS:
        try:
            disc_net = ipaddress.IPv4Network(cidr.strip(), strict=False)
            for h in disc_net.hosts():
                s = str(h)
                if s != SERVER_HOST_IP and s not in all_hosts:
                    all_hosts.append(s)
        except ValueError:
            logger.warning("Invalid CAMERA_DISCOVERY_SUBNETS entry %s — skipped", cidr)

    if not all_hosts:
        return []

    def _ping(ip):
        cmd = ["ping", "-n", "1", "-w", "300", ip] if is_windows \
              else ["ping", "-c", "1", "-W", "1", ip]
        try:
            subprocess.run(cmd, capture_output=True, timeout=2)
        except Exception:
            pass

    # Fire all pings in parallel (I/O bound, not CPU bound).
    # Cap workers at 64 so a /24 (254 hosts) doesn't spawn 254 threads.
    max_workers = min(64, len(all_hosts))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        list(pool.map(_ping, all_hosts))

    # Read the ARP cache — covers all subnets at once.
    try:
        if is_windows:
            out = subprocess.check_output(["arp", "-a"], timeout=5,
                                          encoding="utf-8", errors="replace")
        else:
            out = subprocess.check_output(["arp", "-n"], timeout=5,
                                          encoding="utf-8", errors="replace")
    except Exception as exc:
        logger.warning("ARP cache read failed: %s", exc)
        return []

    # Build the set of all subnets we care about for filtering.
    all_networks: list = []
    try:
        all_networks.append(ipaddress.IPv4Network(CAMERA_SUBNET, strict=False))
    except ValueError:
        pass
    for cidr in CAMERA_DISCOVERY_SUBNETS:
        try:
            all_networks.append(ipaddress.IPv4Network(cidr.strip(), strict=False))
        except ValueError:
            pass

    devices = []
    for line in out.splitlines():
        # Windows:  10.10.3.50   aa-bb-cc-dd-ee-ff  dynamic
        # Linux:    10.10.3.50   0x1 0x2 aa:bb:cc:dd:ee:ff  eth0
        ip_match  = re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", line)
        mac_match = re.search(r"([0-9a-fA-F]{2}[:\-][0-9a-fA-F]{2}[:\-]"
                               r"[0-9a-fA-F]{2}[:\-][0-9a-fA-F]{2}[:\-]"
                               r"[0-9a-fA-F]{2}[:\-][0-9a-fA-F]{2})", line)
        if not ip_match or not mac_match:
            continue
        ip = ip_match.group(1)
        if ip == SERVER_HOST_IP:
            continue
        try:
            addr = ipaddress.IPv4Address(ip)
            # Only include IPs that are in one of our scanned subnets.
            if not any(addr in net for net in all_networks):
                continue
        except ValueError:
            continue
        # Normalise MAC to aa:bb:cc:dd:ee:ff lowercase.
        mac = mac_match.group(1).replace("-", ":").lower()
        if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
            continue
        # Determine which subnet this device is on.
        subnet_label = CAMERA_SUBNET
        for net in all_networks:
            if addr in net:
                subnet_label = str(net)
                break
        devices.append({"ip": ip, "mac": mac, "vendor": _mac_vendor(mac),
                         "subnet": subnet_label})

    # Deduplicate by MAC (ARP may list same device on multiple interfaces).
    seen = {}
    for d in devices:
        seen[d["mac"]] = d
    # Tag each device with whether its OUI matches a known camera vendor.
    result = []
    for d in seen.values():
        d["is_camera"] = _is_camera_mac(d["mac"])
        result.append(d)
    return result


async def _network_scanner_loop():
    """Async background loop: scan subnet every NETWORK_SCAN_INTERVAL_SECONDS.

    All discovered devices are written to direct_camera so the full device
    table is complete. ONLY devices that look like cameras (known OUI or
    allowlisted MAC) are added to _pending_devices for the popup — this
    stops PCs, printers and other network devices from flooding the UI.
    Set CAMERA_OUI_FILTER=false in .env to disable this filtering.
    """
    while True:
        try:
            devices = await asyncio.get_event_loop().run_in_executor(
                None, _scan_subnet_once
            )
            if devices:
                with db_cursor(commit=True) as cur:
                    for d in devices:
                        cur.execute(
                            """INSERT INTO direct_camera
                                 (mac_address, discovered_ip, vendor, last_seen_at,
                                  status, discovered_at)
                               VALUES (%s, %s, %s, NOW(), 'discovered', NOW())
                               ON CONFLICT (mac_address) DO UPDATE SET
                                 discovered_ip = EXCLUDED.discovered_ip,
                                 vendor        = EXCLUDED.vendor,
                                 last_seen_at  = NOW(),
                                 status = CASE
                                   WHEN direct_camera.status = 'discovered'
                                   THEN 'discovered'
                                   ELSE direct_camera.status
                                 END""",
                            (d["mac"], d["ip"], d["vendor"]),
                        )
                        # Only add to pending popup if it looks like a camera
                        # (or the OUI filter is turned off).
                        if not CAMERA_OUI_FILTER or d.get("is_camera"):
                            with _scan_lock:
                                _pending_devices.setdefault(d["mac"], {
                                    "ip": d["ip"],
                                    "vendor": d["vendor"],
                                    "is_camera": d.get("is_camera", False),
                                    "ts": time.time(),
                                })
        except Exception as exc:
            logger.warning("Network scanner error: %s", exc)
        await asyncio.sleep(NETWORK_SCAN_INTERVAL_SECONDS)


# Register the scanner loop in the lifespan (injected below via monkeypatch
# at the end of this section so the lifespan function above is not duplicated).
_network_scanner_task = None


@app.get("/api/network/pending-devices")
def get_pending_devices(user: dict = Depends(current_user)):
    """Return devices discovered since last seen but not yet assigned an IP/camera.

    With CAMERA_OUI_FILTER=true (default) only camera-vendor MACs reach this
    list, so the popup is never triggered by a PC or printer on the network.
    """
    require_permission(user, "cameras", "can_view")
    with _scan_lock:
        pending = dict(_pending_devices)

    with db_cursor() as cur:
        cur.execute(
            "SELECT mac_address, assigned_ip, camera_id FROM direct_camera"
        )
        already_assigned = {row["mac_address"] for row in cur.fetchall()
                            if row["assigned_ip"] or row["camera_id"]}

    result = []
    for mac, info in pending.items():
        if mac not in already_assigned:
            result.append({"mac": mac, **info})
    return {"devices": result, "oui_filter_active": CAMERA_OUI_FILTER}


@app.post("/api/network/dismiss-pending/{mac}")
def dismiss_pending(mac: str, user: dict = Depends(current_user)):
    """Dismiss a pending-device popup (user chose to ignore this device)."""
    require_permission(user, "cameras", "can_view")
    with _scan_lock:
        _pending_devices.pop(mac, None)
    return {"status": "dismissed"}


@app.get("/api/network/scan")
def trigger_scan(request: Request, user: dict = Depends(current_user)):
    """Trigger an on-demand subnet scan and return current devices immediately.

    The result is whatever the ARP cache shows right now (may be stale by a
    few seconds). The background scanner also runs automatically.
    """
    require_permission(user, "cameras", "can_edit")
    devices = _scan_subnet_once()
    if devices:
        with db_cursor(commit=True) as cur:
            for d in devices:
                cur.execute(
                    """INSERT INTO direct_camera
                         (mac_address, discovered_ip, vendor, last_seen_at,
                          status, discovered_at)
                       VALUES (%s, %s, %s, NOW(), 'discovered', NOW())
                       ON CONFLICT (mac_address) DO UPDATE SET
                         discovered_ip = EXCLUDED.discovered_ip,
                         vendor        = EXCLUDED.vendor,
                         last_seen_at  = NOW()""",
                    (d["mac"], d["ip"], d["vendor"]),
                )
    record_action(user, "NETWORK_SCAN", "cameras", None, {"found": len(devices)}, request)
    return {"found": len(devices), "devices": devices}


@app.get("/api/network/devices")
def list_direct_devices(user: dict = Depends(current_user)):
    """List all discovered direct-connect devices with their camera linkage."""
    require_permission(user, "cameras", "can_view")
    with db_cursor() as cur:
        cur.execute(
            """SELECT d.device_id, d.mac_address, d.discovered_ip, d.assigned_ip,
                      d.camera_id, d.switch_port, d.connection_type,
                      d.onvif_supported, d.vendor, d.model_name,
                      d.firmware_version, d.status, d.last_seen_at,
                      d.discovered_at, d.notes,
                      d.onvif_username, d.onvif_password,
                      d.detected_rtsp_url,
                      c.camera_name, c.camera_code, c.last_stream_status
                 FROM direct_camera d
                 LEFT JOIN camera_master c ON c.camera_id = d.camera_id
                ORDER BY d.last_seen_at DESC"""
        )
        return rows_to_json(cur.fetchall())


@app.get("/api/network/devices/{device_id}")
def get_direct_device(device_id: int, user: dict = Depends(current_user)):
    """Single device detail."""
    require_permission(user, "cameras", "can_view")
    with db_cursor() as cur:
        cur.execute(
            """SELECT d.*, c.camera_name, c.camera_code, c.last_stream_status,
                      c.rtsp_url IS NOT NULL AS has_rtsp
                 FROM direct_camera d
                 LEFT JOIN camera_master c ON c.camera_id = d.camera_id
                WHERE d.device_id = %s""",
            (device_id,),
        )
        row = cur.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Device not found.")
    return json_safe(dict(row))


@app.put("/api/network/devices/{device_id}")
def update_direct_device(
    device_id: int, payload: DirectDeviceUpdateIn,
    request: Request, user: dict = Depends(current_user),
):
    """Update a device's switch port, connection type, notes, or ONVIF credentials."""
    require_permission(user, "cameras", "can_edit")
    with db_cursor(commit=True) as cur:
        cur.execute("SELECT device_id FROM direct_camera WHERE device_id = %s",
                    (device_id,))
        if cur.fetchone() is None:
            raise HTTPException(status_code=404, detail="Device not found.")
        updates = {}
        if payload.switch_port is not None:
            updates["switch_port"] = payload.switch_port
        if payload.connection_type is not None:
            if payload.connection_type not in ("poe", "non_poe", "unknown"):
                raise HTTPException(status_code=400,
                                    detail="connection_type must be poe, non_poe or unknown.")
            updates["connection_type"] = payload.connection_type
        if payload.notes is not None:
            updates["notes"] = payload.notes
        if payload.onvif_username is not None:
            updates["onvif_username"] = payload.onvif_username
        if payload.onvif_password is not None:
            updates["onvif_password"] = payload.onvif_password
        if not updates:
            cur.execute("SELECT * FROM direct_camera WHERE device_id = %s", (device_id,))
            return json_safe(dict(cur.fetchone()))
        set_sql = ", ".join(f"{k} = %s" for k in updates)
        cur.execute(
            f"UPDATE direct_camera SET {set_sql} WHERE device_id = %s RETURNING *",
            list(updates.values()) + [device_id],
        )
        row = dict(cur.fetchone())
    record_action(user, "UPDATE_DIRECT_DEVICE", "cameras", None,
                  {"device_id": device_id, **updates}, request)
    return json_safe(row)


@app.post("/api/network/assign-ip")
def assign_ip_to_device(
    payload: AssignIpIn, request: Request, user: dict = Depends(current_user),
):
    """Assign an IP address to a discovered device.

    For ONVIF cameras: pushes the new IP via ONVIF SetNetworkInterfaces.
    For non-ONVIF cameras: records the IP the user has manually set on the
    camera's web interface.

    The new IP must fall within CAMERA_SUBNET and the configured scan range.
    """
    require_permission(user, "cameras", "can_edit")

    # Validate the IP is in-subnet and in the allowed range.
    try:
        new_addr = ipaddress.IPv4Address(payload.new_ip)
        network  = ipaddress.IPv4Network(CAMERA_SUBNET, strict=False)
        start    = ipaddress.IPv4Address(CAMERA_IP_SCAN_START)
        end      = ipaddress.IPv4Address(CAMERA_IP_SCAN_END)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid IP or subnet config: {exc}")

    if new_addr not in network:
        raise HTTPException(status_code=400,
                            detail=f"{payload.new_ip} is not in subnet {CAMERA_SUBNET}.")
    if not (start <= new_addr <= end):
        raise HTTPException(
            status_code=400,
            detail=f"{payload.new_ip} is outside the allowed range "
                   f"{CAMERA_IP_SCAN_START}–{CAMERA_IP_SCAN_END}.",
        )
    if str(new_addr) == SERVER_HOST_IP:
        raise HTTPException(status_code=400,
                            detail="Cannot assign the server's own IP to a camera.")

    # Check the device exists.
    with db_cursor() as cur:
        cur.execute(
            "SELECT device_id, mac_address, discovered_ip, onvif_supported "
            "FROM direct_camera WHERE device_id = %s",
            (payload.device_id,),
        )
        device = cur.fetchone()
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found.")

    device = dict(device)
    onvif_result = {"tried": False, "success": False, "error": None}

    # Attempt ONVIF IP assignment if credentials are provided.
    if payload.username and payload.password and device.get("discovered_ip"):
        onvif_result["tried"] = True
        try:
            _onvif_set_ip(
                host=device["discovered_ip"],
                username=payload.username,
                password=payload.password,
                new_ip=payload.new_ip,
                subnet_mask=SERVER_SUBNET_MASK,
            )
            onvif_result["success"] = True
        except Exception as exc:
            onvif_result["error"] = str(exc)
            logger.warning("ONVIF IP assignment failed for device %d: %s",
                           payload.device_id, exc)

    # Save the assignment regardless of ONVIF success (user may have set it
    # manually on the camera's web UI).
    with db_cursor(commit=True) as cur:
        cur.execute(
            """UPDATE direct_camera SET
                 assigned_ip      = %s,
                 switch_port      = COALESCE(%s, switch_port),
                 connection_type  = %s,
                 onvif_username   = COALESCE(%s, onvif_username),
                 onvif_password   = COALESCE(%s, onvif_password),
                 onvif_supported  = CASE WHEN %s THEN TRUE
                                         WHEN %s IS FALSE THEN FALSE
                                         ELSE onvif_supported END,
                 status           = 'assigned'
               WHERE device_id = %s
               RETURNING *""",
            (
                payload.new_ip,
                payload.switch_port,
                payload.connection_type,
                payload.username,
                payload.password,
                onvif_result["success"],    # TRUE  → mark onvif_supported = TRUE
                onvif_result["tried"],      # FALSE → mark onvif_supported = FALSE
                payload.device_id,
            ),
        )
        row = dict(cur.fetchone())

    # Dismiss from the pending popup.
    with _scan_lock:
        _pending_devices.pop(device["mac_address"], None)

    record_action(user, "ASSIGN_IP", "cameras", None,
                  {"device_id": payload.device_id, "new_ip": payload.new_ip,
                   "onvif": onvif_result}, request)
    return json_safe({**row, "onvif_result": onvif_result})


def _onvif_set_ip(host: str, username: str, password: str,
                  new_ip: str, subnet_mask: str, port: int = None):
    """Push a new static IP to a camera via ONVIF SetNetworkInterfaces.

    Brand-agnostic: tries every scheme/port in _ONVIF_CANDIDATES automatically
    unless the caller pins a specific port.  Uses the shared _onvif_post()
    helper so SOAP dialect, TLS handling, and content-type are consistent with
    the rest of the ONVIF code.  Raises RuntimeError on final failure.
    """
    prefix_len = _subnet_to_prefix(subnet_mask)
    body = f"""<tds:SetNetworkInterfaces>
      <tds:InterfaceToken>eth0</tds:InterfaceToken>
      <tds:NetworkInterface>
        <tt:IPv4>
          <tt:Enabled>true</tt:Enabled>
          <tt:Manual>
            <tt:Address>{new_ip}</tt:Address>
            <tt:PrefixLength>{prefix_len}</tt:PrefixLength>
          </tt:Manual>
          <tt:DHCP>false</tt:DHCP>
        </tt:IPv4>
      </tt:NetworkInterface>
    </tds:SetNetworkInterfaces>"""
    action = "http://www.onvif.org/ver10/device/wsdl/SetNetworkInterfaces"

    # Build candidate list — either the pinned port or the full auto-detect list.
    if port is not None:
        candidates = [("http", port)]
    else:
        candidates = _ONVIF_CANDIDATES

    seen: set = set()
    last_error = None
    for scheme, p in candidates:
        key = (scheme, p)
        if key in seen:
            continue
        seen.add(key)
        url = f"{scheme}://{host}:{p}/onvif/device_service"
        try:
            resp = _onvif_post(url, action, body, username, password, timeout=8)
        except Exception as exc:
            last_error = str(exc)
            logger.debug("_onvif_set_ip %s: %s", url, exc)
            continue

        if resp.status_code in (200, 204):
            logger.info("ONVIF SetNetworkInterfaces OK via %s for %s", url, host)
            return  # camera will reboot
        if resp.status_code == 423:
            raise RuntimeError(
                f"Camera returned HTTP 423 (Locked) on {url}. "
                "Complete the first-time password setup on the camera web "
                "interface before assigning an IP via ONVIF."
            )
        if resp.status_code in (401, 403):
            raise RuntimeError(
                f"ONVIF authentication failed (HTTP {resp.status_code}) on {url}. "
                "Check the camera username and password."
            )
        last_error = f"HTTP {resp.status_code} on {url}: {resp.text[:200]}"
        logger.debug("_onvif_set_ip: %s", last_error)

    raise RuntimeError(last_error or "SetNetworkInterfaces failed on all tried endpoints.")


def _verify_rtsp_url(rtsp_url: str, timeout: int = 8) -> bool:
    """Return True if ffprobe can open the RTSP stream successfully.

    Used as a quick gate after saving a camera: if the URL works, nothing more
    to do. If it fails, the caller can try ONVIF re-detection before giving up.
    """
    if not rtsp_url or not _ffmpeg_available():
        return False
    from urllib.parse import unquote
    url = unquote(rtsp_url)
    tls_args = ["-tls_verify", "0"] if url.lower().startswith("rtsps://") else []
    ffprobe = shutil.which("ffprobe") or shutil.which(FFMPEG_PATH.replace("ffmpeg", "ffprobe")) or "ffprobe"
    try:
        result = subprocess.run(
            [ffprobe, "-v", "error", "-rtsp_transport", "tcp"] + tls_args +
            ["-i", url, "-show_entries", "stream=codec_type",
             "-of", "default=noprint_wrappers=1"],
            capture_output=True, timeout=timeout,
        )
        return result.returncode == 0
    except Exception:
        return False


def _subnet_to_prefix(mask: str) -> int:
    """Convert a dotted-decimal subnet mask to its prefix length."""
    try:
        return ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
    except ValueError:
        return 26  # fall back to /26 for 255.255.255.192


# ---------------------------------------------------------------------------
# Universal ONVIF helpers — brand-agnostic, no hardcoded ports or paths
# ---------------------------------------------------------------------------
# Every camera brand has slightly different quirks:
#   - Hikvision / Uniview  → HTTP port 80, SOAP 1.1
#   - Dahua / CP Plus OEM  → HTTP port 8000, SOAP 1.1
#   - Some CP Plus models  → HTTPS port 443 only (TransModeError on HTTP)
#   - Axis                 → HTTP port 80, SOAP 1.2 also accepted
#   - Bosch / Hanwha       → HTTP port 80 or 8080
#
# _probe_onvif() tries every reasonable combination automatically and returns
# the first one that works, so no brand-specific configuration is ever needed.
# ---------------------------------------------------------------------------

_ONVIF_CANDIDATES = [
    # (scheme, port)  — tried in this order for every camera
    ("http",  ONVIF_PORT),   # configured port first (default 8000 for CP Plus)
    ("http",  80),           # standard ONVIF HTTP port
    ("http",  8080),         # Bosch / some Hanwha
    ("https", 443),          # cameras that enforce HTTPS-only ONVIF
    ("https", 8443),         # rare HTTPS alt port
]

def _onvif_soap(username: str, password: str, body_xml: str) -> str:
    """Wrap an ONVIF body in a SOAP 1.1 envelope with WS-Security plain-text auth.

    SOAP 1.1 (schemas.xmlsoap.org envelope) is used because every camera brand
    we have tested accepts it, whereas SOAP 1.2 (w3.org envelope) is rejected
    by older Dahua / CP Plus firmware with a TCP connection reset.
    """
    return f"""<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"
            xmlns:tds="http://www.onvif.org/ver10/device/wsdl"
            xmlns:trt="http://www.onvif.org/ver10/media/wsdl"
            xmlns:tt="http://www.onvif.org/ver10/schema">
  <s:Header>
    <Security xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">
      <UsernameToken>
        <Username>{username}</Username>
        <Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordText">{password}</Password>
      </UsernameToken>
    </Security>
  </s:Header>
  <s:Body>{body_xml}</s:Body>
</s:Envelope>"""


def _onvif_post(url: str, soap_action: str, body_xml: str,
                username: str, password: str, timeout: int = 6) -> requests.Response:
    """POST a single ONVIF SOAP request to *url* and return the Response.

    Uses text/xml (SOAP 1.1 content type) and disables TLS certificate
    verification so self-signed camera certs don't block the call.
    Raises requests.RequestException on network failure.
    """
    soap = _onvif_soap(username, password, body_xml)
    return requests.post(
        url,
        data=soap.encode("utf-8"),
        headers={
            "Content-Type": "text/xml; charset=utf-8",
            "SOAPAction": f'"{soap_action}"',
        },
        timeout=timeout,
        verify=False,  # cameras always use self-signed certs
    )


def _probe_onvif(host: str, username: str, password: str) -> dict:
    """Probe *host* across every common ONVIF scheme/port until one answers.

    Returns a dict:
      {
        "supported": bool,
        "url":       str | None,   # working ONVIF device-service URL
        "scheme":    str | None,   # "http" or "https"
        "port":      int | None,
        "model":     str | None,
        "firmware":  str | None,
        "error":     str | None,
      }

    Tries candidates in _ONVIF_CANDIDATES order. Stops on the first HTTP 200.
    Stops immediately (without trying more candidates) on HTTP 423 or 401
    because those mean the service is reachable — just locked or wrong creds.
    """
    body = "<tds:GetDeviceInformation/>"
    action = "http://www.onvif.org/ver10/device/wsdl/GetDeviceInformation"

    seen_ports: set = set()
    last_error = None

    for scheme, port in _ONVIF_CANDIDATES:
        # Skip duplicate ports (e.g. if ONVIF_PORT == 80 we'd try 80 twice)
        key = (scheme, port)
        if key in seen_ports:
            continue
        seen_ports.add(key)

        url = f"{scheme}://{host}:{port}/onvif/device_service"
        try:
            resp = _onvif_post(url, action, body, username, password, timeout=5)
        except Exception as exc:
            last_error = str(exc)
            logger.debug("_probe_onvif %s: %s", url, exc)
            continue

        if resp.status_code == 200:
            model = firmware = None
            m = re.search(r"<[^>]*Model[^>]*>\s*([^<]+?)\s*<", resp.text)
            fw = re.search(r"<[^>]*FirmwareVersion[^>]*>\s*([^<]+?)\s*<", resp.text)
            if m:
                model = m.group(1)
            if fw:
                firmware = fw.group(1)
            logger.info("_probe_onvif: %s responded OK (model=%s)", url, model)
            return {"supported": True, "url": url, "scheme": scheme,
                    "port": port, "model": model, "firmware": firmware, "error": None}

        if resp.status_code == 423:
            msg = (f"Camera ONVIF is locked (HTTP 423) on {url}. "
                   "Open the camera web interface, complete the first-time "
                   "password setup or enable ONVIF under Network → Advanced, "
                   "then test again.")
            logger.warning("_probe_onvif: 423 on %s", url)
            return {"supported": False, "url": url, "scheme": scheme,
                    "port": port, "model": None, "firmware": None, "error": msg}

        if resp.status_code in (401, 403):
            msg = (f"ONVIF authentication failed (HTTP {resp.status_code}) on {url}. "
                   "Check the camera username and password.")
            logger.warning("_probe_onvif: auth failure on %s", url)
            return {"supported": False, "url": url, "scheme": scheme,
                    "port": port, "model": None, "firmware": None, "error": msg}

        last_error = f"HTTP {resp.status_code} on {url}"
        logger.debug("_probe_onvif: %s → %s", url, last_error)

    return {"supported": False, "url": None, "scheme": None, "port": None,
            "model": None, "firmware": None,
            "error": last_error or "No ONVIF response on any tried endpoint."}


def _get_rtsp_from_onvif(host: str, username: str, password: str,
                          onvif_base_url: str) -> Optional[str]:
    """Ask the camera for its own RTSP stream URL via ONVIF GetStreamUri.

    Works with any ONVIF-compliant camera: the camera tells us the exact URL
    including the correct path, port, and whether TLS is required.  We embed
    the real credentials into the returned URL so the caller can use it
    directly with ffmpeg.

    Returns the RTSP URL string, or None if the call fails.

    Strategy:
      1. GetProfiles  → collect all media-profile tokens
      2. GetStreamUri for the first (main-stream) token → take the Uri field
      3. Replace any host the camera returns (may be 0.0.0.0 or its own
         hostname) with the IP we actually connected to.
      4. Inject username:password into the URL.
    """
    # Derive the media-service URL from the device-service URL.
    # Most cameras host both on the same path prefix.
    media_url = onvif_base_url.replace("/device_service", "/media_service")

    # --- Step 1: GetProfiles ------------------------------------------------
    profiles_body = "<trt:GetProfiles/>"
    profiles_action = "http://www.onvif.org/ver10/media/wsdl/GetProfiles"
    try:
        resp = _onvif_post(media_url, profiles_action, profiles_body,
                           username, password, timeout=6)
    except Exception as exc:
        logger.warning("_get_rtsp_from_onvif: GetProfiles failed for %s: %s", host, exc)
        return None

    if resp.status_code != 200:
        logger.warning("_get_rtsp_from_onvif: GetProfiles HTTP %d for %s", resp.status_code, host)
        return None

    # Extract profile tokens — take the first real one (main stream).
    # The token appears as the 'token' attribute on a Profile element.
    tokens = re.findall(r'<[^>]*Profile[^>]*\btoken="([^"]+)"', resp.text)
    if not tokens:
        # Some cameras put the token as a child element
        tokens = re.findall(r'<tt:token>([^<]+)</tt:token>', resp.text)
    if not tokens:
        logger.warning("_get_rtsp_from_onvif: no profile tokens found for %s", host)
        return None

    main_token = tokens[0]
    logger.debug("_get_rtsp_from_onvif: profiles=%s, using %s", tokens, main_token)

    # --- Step 2: GetStreamUri -----------------------------------------------
    stream_body = f"""<trt:GetStreamUri>
      <trt:StreamSetup>
        <tt:Stream>RTP-Unicast</tt:Stream>
        <tt:Transport><tt:Protocol>RTSP</tt:Protocol></tt:Transport>
      </trt:StreamSetup>
      <trt:ProfileToken>{main_token}</trt:ProfileToken>
    </trt:GetStreamUri>"""
    stream_action = "http://www.onvif.org/ver10/media/wsdl/GetStreamUri"
    try:
        resp2 = _onvif_post(media_url, stream_action, stream_body,
                            username, password, timeout=6)
    except Exception as exc:
        logger.warning("_get_rtsp_from_onvif: GetStreamUri failed for %s: %s", host, exc)
        return None

    if resp2.status_code != 200:
        logger.warning("_get_rtsp_from_onvif: GetStreamUri HTTP %d for %s", resp2.status_code, host)
        return None

    uri_match = re.search(r"<[^>]*Uri[^>]*>\s*([^<]+?)\s*<", resp2.text)
    if not uri_match:
        logger.warning("_get_rtsp_from_onvif: no Uri in GetStreamUri response for %s", host)
        return None

    raw_uri = uri_match.group(1).strip()
    # Decode any XML entities (e.g. &amp; → &)
    raw_uri = raw_uri.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")

    # --- Step 3: Normalise the URI ------------------------------------------
    # Some cameras return 0.0.0.0, their hostname, or a loopback address
    # instead of the real IP. Replace the host part with what we know works.
    try:
        from urllib.parse import urlparse, urlunparse
        parsed = urlparse(raw_uri)
        # Rebuild with the actual host (keep port if present, else keep as-is)
        netloc_host = host if not parsed.port else f"{host}:{parsed.port}"
        normalised = urlunparse(parsed._replace(netloc=netloc_host))
    except Exception:
        normalised = raw_uri  # leave as-is if parsing fails

    # --- Step 4: Inject credentials -----------------------------------------
    # Remove any existing credentials in the URL, then embed the real ones.
    # Percent-encode special characters in the password (e.g. @ → %40).
    try:
        from urllib.parse import urlparse, urlunparse, quote
        parsed2 = urlparse(normalised)
        safe_user = quote(username, safe="")
        safe_pass = quote(password, safe="")
        authed = urlunparse(parsed2._replace(
            netloc=f"{safe_user}:{safe_pass}@{parsed2.hostname}"
                   + (f":{parsed2.port}" if parsed2.port else "")
        ))
    except Exception:
        authed = normalised  # leave without credentials if inject fails

    # --- Step 5: Upgrade to rtsps:// if the camera signals TLS is required ---
    # CP Plus / Dahua cameras append tls=true to the GetStreamUri response when
    # their HTTPS-only security policy is active. Plain rtsp:// to those cameras
    # results in a TCP connection reset, so we must switch to rtsps://.
    if "tls=true" in authed.lower() and authed.lower().startswith("rtsp://"):
        authed = "rtsps://" + authed[len("rtsp://"):]
        logger.info("_get_rtsp_from_onvif: upgraded to rtsps:// for %s (tls=true in URI)", host)

    logger.info("_get_rtsp_from_onvif: %s → %s", host, authed)
    return authed


@app.post("/api/network/devices/{device_id}/test-onvif")
def test_onvif(
    device_id: int, request: Request, user: dict = Depends(current_user),
):
    """Probe a device to see if it supports ONVIF, then auto-fetch its RTSP URL.

    Uses the brand-agnostic _probe_onvif() helper which tries every common
    scheme/port combination automatically — no brand-specific configuration
    needed.  On success it also calls _get_rtsp_from_onvif() so the RTSP URL
    is discovered from the camera itself (correct path, TLS flag, etc.) rather
    than guessed from a pattern.  Both results are saved to direct_camera and,
    if the device already has a linked camera_master row, the RTSP URL there is
    also updated.
    """
    require_permission(user, "cameras", "can_edit")
    with db_cursor() as cur:
        cur.execute(
            """SELECT device_id, assigned_ip, discovered_ip,
                      onvif_username, onvif_password, camera_id
               FROM direct_camera WHERE device_id = %s""",
            (device_id,),
        )
        row = cur.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Device not found.")
    device = dict(row)
    ip = device.get("assigned_ip") or device.get("discovered_ip")
    if not ip:
        raise HTTPException(status_code=400, detail="No IP known for this device.")

    username = device.get("onvif_username") or "admin"
    password = device.get("onvif_password") or "admin"

    # --- Probe ONVIF (brand-agnostic, tries all scheme/port combos) ---------
    probe = _probe_onvif(ip, username, password)

    detected_rtsp = None
    if probe["supported"] and probe["url"]:
        # Camera answered ONVIF — now ask it for its own RTSP stream URL.
        detected_rtsp = _get_rtsp_from_onvif(ip, username, password, probe["url"])

    # --- Persist results ----------------------------------------------------
    with db_cursor(commit=True) as cur:
        cur.execute(
            """UPDATE direct_camera SET
                 onvif_supported   = %s,
                 model_name        = COALESCE(%s, model_name),
                 firmware_version  = COALESCE(%s, firmware_version),
                 detected_rtsp_url = COALESCE(%s, detected_rtsp_url)
               WHERE device_id = %s""",
            (probe["supported"], probe["model"], probe["firmware"],
             detected_rtsp, device_id),
        )
        # If the device is already linked to a camera_master row, update the
        # stored RTSP URL there too so Live View picks it up immediately.
        if detected_rtsp and device.get("camera_id"):
            cur.execute(
                "UPDATE camera_master SET rtsp_url = %s WHERE camera_id = %s",
                (detected_rtsp, device["camera_id"]),
            )

    return {
        "device_id":      device_id,
        "ip":             ip,
        "onvif_supported": probe["supported"],
        "model_name":     probe["model"],
        "firmware":       probe["firmware"],
        "onvif_url":      probe["url"],
        "detected_rtsp":  detected_rtsp,
        "error":          probe["error"],
    }


@app.post("/api/network/devices/{device_id}/add-camera")
def add_direct_camera(
    device_id: int, payload: AddDirectCameraIn,
    request: Request, user: dict = Depends(current_user),
):
    """Create a camera_master row for a direct-connect device and link them.

    After this call the camera appears in Live View and can have recording
    and AI features configured. The connection_type is set to 'direct'.

    RTSP URL resolution order (first non-empty wins):
      1. payload.rtsp_url  — user typed one in manually
      2. detected_rtsp_url — already discovered by a previous Test ONVIF call
      3. Auto-detect now   — calls ONVIF GetStreamUri on the fly if credentials exist
      4. Pattern fallback  — constructs a best-guess URL from NON_ONVIF_RTSP_PATTERNS
    This means the user never has to type an RTSP URL for ONVIF cameras.
    """
    require_permission(user, "cameras", "can_edit")

    with db_cursor() as cur:
        cur.execute(
            """SELECT device_id, assigned_ip, mac_address, vendor,
                      onvif_username, onvif_password, onvif_supported,
                      detected_rtsp_url
               FROM direct_camera WHERE device_id = %s""",
            (device_id,),
        )
        device = cur.fetchone()
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found.")
    device = dict(device)

    if not payload.plant_id:
        raise HTTPException(status_code=400, detail="plant_id is required.")
    if not is_global_admin(user) and user.get("plant_id") != payload.plant_id:
        raise HTTPException(status_code=403,
                            detail="You can only add cameras to your own plant.")

    # Merge payload credentials with what's already stored (payload wins).
    username = payload.username or device.get("onvif_username") or "admin"
    password = payload.password or device.get("onvif_password") or "admin"
    ip       = device.get("assigned_ip") or ""

    # --- Resolve RTSP URL ---------------------------------------------------
    rtsp_url = (payload.rtsp_url or "").strip()

    if not rtsp_url:
        rtsp_url = device.get("detected_rtsp_url") or ""

    if not rtsp_url and ip and device.get("onvif_supported"):
        # Try to fetch the URL live from the camera via ONVIF GetStreamUri.
        probe = _probe_onvif(ip, username, password)
        if probe["supported"] and probe["url"]:
            detected = _get_rtsp_from_onvif(ip, username, password, probe["url"])
            if detected:
                rtsp_url = detected
                # Cache it for next time.
                with db_cursor(commit=True) as cur:
                    cur.execute(
                        "UPDATE direct_camera SET detected_rtsp_url = %s WHERE device_id = %s",
                        (rtsp_url, device_id),
                    )

    if not rtsp_url and ip:
        # Last resort: build a pattern URL from the brand table.
        vendor = (device.get("vendor") or "").strip()
        pattern_key = next(
            (k for k in NON_ONVIF_RTSP_PATTERNS
             if vendor.lower() in k.lower() or k.lower() in vendor.lower()),
            "Generic/Other"
        )
        rtsp_url = (NON_ONVIF_RTSP_PATTERNS[pattern_key]
                    .replace("{user}",     username)
                    .replace("{password}", password)
                    .replace("{ip}",       ip)
                    .replace("{port}",     "554"))

    if not rtsp_url:
        raise HTTPException(
            status_code=400,
            detail="Could not determine an RTSP URL. Enter it manually or run "
                   "Test ONVIF first to auto-detect it."
        )

    # --- Create camera_master row -------------------------------------------
    with db_cursor(commit=True) as cur:
        try:
            cur.execute(
                """INSERT INTO camera_master
                     (camera_name, rtsp_url, brand_id, plant_id,
                      location_description, status, connection_type)
                   VALUES (%s, %s, %s, %s, %s, 'active', 'direct')
                   RETURNING camera_id, camera_name, plant_id""",
                (payload.camera_name.strip(), rtsp_url,
                 payload.brand_id, payload.plant_id,
                 (payload.location_description or "").strip()),
            )
            cam_row = dict(cur.fetchone())
        except psycopg2.errors.UniqueViolation as exc:
            raise HTTPException(
                status_code=400,
                detail="A camera with that name already exists at this plant.",
            ) from exc

        # Link the device to the new camera.
        cur.execute(
            """UPDATE direct_camera SET
                 camera_id      = %s,
                 status         = 'online',
                 onvif_username = COALESCE(%s, onvif_username),
                 onvif_password = COALESCE(%s, onvif_password)
               WHERE device_id = %s""",
            (cam_row["camera_id"], payload.username, payload.password, device_id),
        )

    # --- Verify the stream works, re-detect via ONVIF if it doesn't ----------
    # This is the permanent fix for "stream unavailable": every camera is
    # probe-verified at add-time. If the stored URL fails (wrong scheme, wrong
    # path, percent-encoded password, etc.) we re-run ONVIF GetStreamUri to get
    # the exact URL the camera itself reports, then save it before returning.
    if ip and not _verify_rtsp_url(rtsp_url, timeout=10):
        logger.warning("add_direct_camera: stream probe failed for %s, re-detecting via ONVIF", ip)
        probe = _probe_onvif(ip, username, password)
        if probe["supported"] and probe["url"]:
            fresh_rtsp = _get_rtsp_from_onvif(ip, username, password, probe["url"])
            if fresh_rtsp and fresh_rtsp != rtsp_url and _verify_rtsp_url(fresh_rtsp, timeout=10):
                rtsp_url = fresh_rtsp
                with db_cursor(commit=True) as cur:
                    cur.execute(
                        "UPDATE camera_master SET rtsp_url = %s WHERE camera_id = %s",
                        (rtsp_url, cam_row["camera_id"]),
                    )
                    cur.execute(
                        "UPDATE direct_camera SET detected_rtsp_url = %s WHERE device_id = %s",
                        (rtsp_url, device_id),
                    )
                logger.info("add_direct_camera: stream re-detected → %s", rtsp_url)

    record_action(user, "ADD_DIRECT_CAMERA", "cameras", cam_row["plant_id"],
                  {"device_id": device_id,
                   "camera_id": cam_row["camera_id"],
                   "camera_name": cam_row["camera_name"],
                   "rtsp_url": rtsp_url}, request)
    return json_safe({**cam_row, "device_id": device_id, "rtsp_url": rtsp_url})


@app.post("/api/network/add-by-ip")
def add_device_by_ip(
    payload: dict = Body(...),
    request: Request = None,
    user: dict = Depends(current_user),
):
    """Manually register a camera by its known IP address.

    Used when the auto-scanner hasn't discovered the device yet — e.g. when
    the camera was just moved to the correct subnet but the scan hasn't run,
    or when the OUI filter would have blocked its popup.

    Creates a direct_camera row (or updates the existing one for that IP),
    then adds it to _pending_devices so the popup fires immediately.
    """
    require_permission(user, "cameras", "can_edit")
    ip = (payload.get("ip") or "").strip()
    if not ip:
        raise HTTPException(status_code=400, detail="ip is required.")
    # Validate it's a real IP
    try:
        ipaddress.IPv4Address(ip)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"'{ip}' is not a valid IP address.")

    # Try to get the MAC from the ARP cache (ping first to populate it).
    try:
        subprocess.run(["ping", "-n", "1", "-w", "1000", ip],
                       capture_output=True, timeout=3)
    except Exception:
        pass

    mac = None
    try:
        import platform
        if platform.system().lower() == "windows":
            out = subprocess.check_output(["arp", "-a"], timeout=5,
                                          encoding="utf-8", errors="replace")
        else:
            out = subprocess.check_output(["arp", "-n"], timeout=5,
                                          encoding="utf-8", errors="replace")
        for line in out.splitlines():
            if ip in line:
                mac_match = re.search(
                    r"([0-9a-fA-F]{2}[:\-][0-9a-fA-F]{2}[:\-]"
                    r"[0-9a-fA-F]{2}[:\-][0-9a-fA-F]{2}[:\-]"
                    r"[0-9a-fA-F]{2}[:\-][0-9a-fA-F]{2})", line)
                if mac_match:
                    mac = mac_match.group(1).replace("-", ":").lower()
                    break
    except Exception:
        pass

    # If we still have no MAC use a placeholder derived from the IP so the
    # unique constraint on mac_address doesn't block the insert.
    if not mac:
        octets = ip.split(".")
        mac = f"00:00:{int(octets[0]):02x}:{int(octets[1]):02x}:{int(octets[2]):02x}:{int(octets[3]):02x}"

    vendor = _mac_vendor(mac) if mac else "Unknown"
    if vendor == "Unknown":
        vendor = payload.get("vendor") or "Unknown"

    username = (payload.get("username") or "").strip() or None
    password = (payload.get("password") or "").strip() or None

    with db_cursor(commit=True) as cur:
        cur.execute(
            """INSERT INTO direct_camera
                 (mac_address, discovered_ip, assigned_ip, vendor,
                  onvif_username, onvif_password,
                  last_seen_at, status, discovered_at)
               VALUES (%s, %s, %s, %s, %s, %s, NOW(), 'discovered', NOW())
               ON CONFLICT (mac_address) DO UPDATE SET
                 discovered_ip  = EXCLUDED.discovered_ip,
                 assigned_ip    = EXCLUDED.assigned_ip,
                 vendor         = COALESCE(NULLIF(EXCLUDED.vendor,'Unknown'), direct_camera.vendor),
                 onvif_username = COALESCE(EXCLUDED.onvif_username, direct_camera.onvif_username),
                 onvif_password = COALESCE(EXCLUDED.onvif_password, direct_camera.onvif_password),
                 last_seen_at   = NOW()
               RETURNING device_id, mac_address, discovered_ip, vendor, status""",
            (mac, ip, ip, vendor, username, password),
        )
        row = dict(cur.fetchone())

    # Force the popup immediately — bypass OUI filter since user manually added this.
    with _scan_lock:
        _pending_devices[mac] = {
            "ip": ip,
            "vendor": vendor,
            "is_camera": True,
            "subnet": CAMERA_SUBNET,
            "ts": time.time(),
        }

    record_action(user, "ADD_DEVICE_BY_IP", "cameras", None,
                  {"ip": ip, "mac": mac, "vendor": vendor}, request)
    return json_safe({**row, "message": f"Device at {ip} added. Popup will appear on Camera Config page."})


@app.get("/api/network/rtsp-patterns")
def rtsp_patterns(user: dict = Depends(current_user)):
    """Return the hardcoded RTSP URL patterns for non-ONVIF brands."""
    require_permission(user, "cameras", "can_view")
    return {
        "brands": [
            {"brand": k, "pattern": v}
            for k, v in NON_ONVIF_RTSP_PATTERNS.items()
        ]
    }


@app.get("/api/network/poe-ports")
def get_poe_ports(user: dict = Depends(current_user)):
    """Return the switch ports with their camera assignments.

    CP Plus CP-DNW-GPU4C2-48G: ports 1-4 are PoE (cameras),
    ports 5-6 are standard Gigabit uplinks (connect to main network/router).
    """
    require_permission(user, "cameras", "can_view")
    with db_cursor() as cur:
        cur.execute(
            """SELECT d.switch_port, d.device_id, d.mac_address,
                      d.assigned_ip, d.vendor, d.connection_type,
                      d.status, d.camera_id, c.camera_name,
                      c.last_stream_status
                 FROM direct_camera d
                 LEFT JOIN camera_master c ON c.camera_id = d.camera_id
                WHERE d.switch_port IS NOT NULL
                ORDER BY d.switch_port"""
        )
        assigned = {row["switch_port"]: json_safe(dict(row))
                    for row in cur.fetchall()}

    # Build port config dynamically from .env switch settings.
    # PoE ports come first (1..SWITCH_POE_PORTS), then uplink ports.
    PORT_CONFIG = []
    for i in range(1, SWITCH_POE_PORTS + 1):
        PORT_CONFIG.append({"num": i, "type": "poe", "label": f"PoE {i}"})
    for i in range(1, SWITCH_UPLINK_PORTS + 1):
        PORT_CONFIG.append({"num": SWITCH_POE_PORTS + i, "type": "uplink",
                             "label": f"Uplink {i}"})
    ports = []
    for pc in PORT_CONFIG:
        port_data = assigned.get(pc["num"], {
            "switch_port": pc["num"],
            "device_id": None,
            "mac_address": None,
            "assigned_ip": None,
            "vendor": None,
            "connection_type": None,
            "status": "empty",
            "camera_id": None,
            "camera_name": None,
            "last_stream_status": None,
        })
        port_data["port_type"] = pc["type"]
        port_data["port_label"] = pc["label"]
        ports.append(port_data)

    return {"ports": ports, "switch_model": SWITCH_MODEL,
            "managed": False,
            "poe_ports": SWITCH_POE_PORTS,
            "uplink_ports": SWITCH_UPLINK_PORTS,
            "total_ports": SWITCH_POE_PORTS + SWITCH_UPLINK_PORTS,
            "note": f"Ports 1-{SWITCH_POE_PORTS}: PoE (cameras). "
                    f"Ports {SWITCH_POE_PORTS+1}-{SWITCH_POE_PORTS+SWITCH_UPLINK_PORTS}: "
                    f"Uplink (main network). Unmanaged switch — remote PoE power control not available."}


@app.put("/api/network/poe-ports/{port_number}")
def update_poe_port(
    port_number: int, request: Request, user: dict = Depends(current_user),
    device_id: Optional[int] = Body(None),
):
    """Assign or unassign a device to a switch port number (1–8)."""
    require_permission(user, "cameras", "can_edit")
    if not (1 <= port_number <= SWITCH_POE_PORTS + SWITCH_UPLINK_PORTS):
        raise HTTPException(status_code=400,
                            detail=f"Port number must be 1–{SWITCH_POE_PORTS + SWITCH_UPLINK_PORTS}.")
    with db_cursor(commit=True) as cur:
        # Clear any existing assignment for this port.
        cur.execute(
            "UPDATE direct_camera SET switch_port = NULL WHERE switch_port = %s",
            (port_number,),
        )
        if device_id is not None:
            cur.execute(
                "SELECT device_id FROM direct_camera WHERE device_id = %s",
                (device_id,),
            )
            if cur.fetchone() is None:
                raise HTTPException(status_code=404, detail="Device not found.")
            cur.execute(
                "UPDATE direct_camera SET switch_port = %s WHERE device_id = %s",
                (port_number, device_id),
            )
    record_action(user, "UPDATE_POE_PORT", "cameras", None,
                  {"port": port_number, "device_id": device_id}, request)
    return {"port_number": port_number, "device_id": device_id, "status": "updated"}


@app.get("/api/network/config")
def network_config(user: dict = Depends(current_user)):
    """Return the current server network configuration (read-only, from .env).

    Shown in the Camera Config tab so the user can verify the subnet before
    assigning IPs. Update SERVER_HOST_IP etc. in .env to change these values.
    """
    require_permission(user, "cameras", "can_view")
    return {
        "server_ip": SERVER_HOST_IP,
        "subnet_mask": SERVER_SUBNET_MASK,
        "camera_subnet": CAMERA_SUBNET,
        "scan_start": CAMERA_IP_SCAN_START,
        "scan_end": CAMERA_IP_SCAN_END,
        "scan_interval_seconds": NETWORK_SCAN_INTERVAL_SECONDS,
        "discovery_subnets": CAMERA_DISCOVERY_SUBNETS,
        "onvif_port": ONVIF_PORT,
        "switch_model": SWITCH_MODEL,
        "switch_poe_ports": SWITCH_POE_PORTS,
        "switch_uplink_ports": SWITCH_UPLINK_PORTS,
        "note": "To change these values update .env and restart the server.",
    }


# ==========================================================
# 13. HEALTH CHECK + FRONTEND
# ==========================================================

@app.get("/health")
def health():
    """Liveness probe for the load balancer.

    Deliberately unauthenticated but free of internal detail: it reports that the
    process is up and the database answers, nothing more.
    """
    database_ok = True
    try:
        with db_cursor(dict_rows=False) as cur:
            cur.execute("SELECT 1")
            cur.fetchone()
    except Exception:
        database_ok = False

    payload = {"status": "ok" if database_ok else "degraded", "database": database_ok}
    return JSONResponse(payload, status_code=200 if database_ok else 503)


@app.get("/")
def serve_frontend():
    """Serve the single-page frontend."""
    index_path = os.path.join(BASE_DIR, "index.html")
    if not os.path.exists(index_path):
        raise HTTPException(status_code=404, detail="index.html not found next to main.py.")
    return FileResponse(index_path)


@app.get("/logo.png")
def serve_logo():
    """Optional company logo, if one is placed next to main.py."""
    logo_path = os.path.join(BASE_DIR, "logo.png")
    if not os.path.exists(logo_path):
        raise HTTPException(status_code=404, detail="logo.png not found.")
    return FileResponse(logo_path, media_type="image/png")


@app.get("/snapshots/{filename}")
def serve_snapshot(filename: str):
    """Serve a detection snapshot written by the detection worker.

    Left unauthenticated on purpose so the images also render inside alert
    emails, whose mail clients cannot present a session cookie. The filenames
    are random UUIDs, so a URL is unguessable, and the path is pinned to
    SNAPSHOT_DIR with the basename only, so it cannot be walked outside it.
    """
    safe = os.path.basename(filename)
    if not re.fullmatch(r"[A-Za-z0-9._-]+\.(jpg|jpeg|png)", safe or ""):
        raise HTTPException(status_code=404, detail="Not found.")
    path = os.path.join(SNAPSHOT_DIR, safe)
    if not os.path.isfile(path):
        raise HTTPException(status_code=404, detail="Snapshot not found.")
    media = "image/png" if safe.lower().endswith(".png") else "image/jpeg"
    return FileResponse(path, media_type=media,
                        headers={"Cache-Control": "public, max-age=86400"})


# ==========================================================
# ENTRY POINT
# ----------------------------------------------------------
#   python main.py
# or, for auto-reload while developing:
#   uvicorn main:app --reload
# ==========================================================

if __name__ == "__main__":
    import uvicorn

    # Binding to 0.0.0.0 makes the app reachable from other machines on the
    # plant network, which is the point of an on-premise deployment. Everything
    # except /health and / requires a session or an API key.
    uvicorn.run(
        "main:app",
        host=_env("APP_HOST", "0.0.0.0"),
        port=_env_int("APP_PORT", 8000),
        reload=_env_bool("APP_RELOAD", False),
    )
