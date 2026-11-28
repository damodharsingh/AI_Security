#!/usr/bin/env python
# =========================================================================
# Baldota AI Security Surveillance Platform — standalone recording worker
# =========================================================================
#
# Runs as its own process (python recorder.py), completely separate from the
# web tier (main.py). It communicates with the web tier over HTTP only:
#
#   GET  /api/recordings/worker-config  → which cameras to record + settings
#                                         (authenticated with X-API-Key)
#   (file writes go directly to RECORDING_DIR on the local filesystem)
#
# HOW RECORDING WORKS
# -------------------
#   * One ffmpeg process per enabled camera.
#   * ffmpeg reads the camera's RTSP stream and writes MP4 segments.
#   * Each segment is RECORDING_SEGMENT_MINUTES long (default 60 min).
#   * Segments land in:
#       {RECORDING_DIR}/{camera_id}/{YYYY-MM-DD}/{HH-MM-SS}.mp4
#   * If a camera goes offline, ffmpeg exits. The worker restarts it
#     automatically after RESTART_DELAY_SECONDS.
#   * Every CLEANUP_INTERVAL_SECONDS the worker deletes segments older than
#     the camera's retention_days.
#   * Every CONFIG_REFRESH_SECONDS the worker re-reads the enabled-camera
#     list so start/stop changes take effect without a worker restart.
#
# STARTING THE WORKER
# -------------------
#   python recorder.py
#
# STOPPING THE WORKER
# -------------------
#   Ctrl+C (SIGINT) or SIGTERM — all ffmpeg subprocesses are killed cleanly.
#
# DEPENDENCIES
# ------------
#   ffmpeg must be on PATH (or set FFMPEG_PATH in .env).
#   requests, python-dotenv (same requirements as detector.py).
# =========================================================================

import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone

import requests

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


# ==========================================================
# CONFIGURATION  (from .env / environment)
# ==========================================================

def _env(name, default=None):
    val = os.environ.get(name)
    return val if val not in (None, "") else default


def _env_int(name, default):
    try:
        return int(str(_env(name, default)).strip())
    except (TypeError, ValueError):
        return int(default)


def _env_bool(name, default):
    val = _env(name)
    if val is None or val == "":
        return default
    return str(val).strip().lower() in ("1", "true", "yes", "on")


BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Web tier URL (loopback when co-located; change to server IP if remote).
API_BASE = _env("DETECTOR_API_BASE", "http://127.0.0.1:8000").rstrip("/")
API_KEY  = _env("INGEST_API_KEY")

# Where MP4 segments are written.
# Sub-structure: {RECORDING_DIR}/{camera_id}/{YYYY-MM-DD}/{HH-MM-SS}.mp4
RECORDING_DIR = _env("RECORDING_DIR", os.path.join(BASE_DIR, "recordings"))

# How often to re-read which cameras should be recorded (seconds).
CONFIG_REFRESH_SECONDS = _env_int("RECORDING_CONFIG_REFRESH", 30)

# How long to wait before restarting a failed ffmpeg process.
RESTART_DELAY_SECONDS = _env_int("RECORDING_RESTART_DELAY", 10)

# How often to run the auto-deletion sweep (seconds).
CLEANUP_INTERVAL_SECONDS = _env_int("RECORDING_CLEANUP_INTERVAL", 3600)

# Default segment length and retention if the server config is missing.
DEFAULT_SEGMENT_MINUTES  = _env_int("RECORDING_SEGMENT_MINUTES", 60)
DEFAULT_RETENTION_DAYS   = _env_int("RECORDING_DEFAULT_RETENTION_DAYS", 30)

# ffmpeg binary path.
FFMPEG_PATH = _env("FFMPEG_PATH", "ffmpeg")

logging.basicConfig(
    level=getattr(logging, _env("LOG_LEVEL", "INFO").upper(), logging.INFO),
    format="[%(asctime)s] %(levelname)s recorder: %(message)s",
)
log = logging.getLogger("recorder")


# ==========================================================
# HELPERS
# ==========================================================

def _resolve_ffmpeg() -> str:
    """Return a usable ffmpeg binary path, or raise RuntimeError."""
    if FFMPEG_PATH and os.path.isabs(FFMPEG_PATH) and os.path.exists(FFMPEG_PATH):
        return FFMPEG_PATH
    found = shutil.which(FFMPEG_PATH) if FFMPEG_PATH else None
    if found:
        return found
    found = shutil.which("ffmpeg")
    if found:
        return found
    raise RuntimeError(
        "ffmpeg not found. Install it and make sure it is on PATH, "
        "or set FFMPEG_PATH in .env."
    )


def _segment_dir(camera_id: int, dt: datetime) -> str:
    """Return (and create) the directory for today's segments."""
    date_str = dt.strftime("%Y-%m-%d")
    path = os.path.join(RECORDING_DIR, str(camera_id), date_str)
    os.makedirs(path, exist_ok=True)
    return path


def _segment_filename(dt: datetime) -> str:
    """Filename for a segment starting at dt: HH-MM-SS.mp4"""
    return dt.strftime("%H-%M-%S") + ".mp4"


def _fetch_config():
    """Fetch the worker camera list.

    Returns a list on success (including an empty list, meaning that no
    cameras are currently enabled). Returns None on a request/API failure
    so callers can preserve the existing recorder state instead of treating
    an outage as an instruction to stop every camera.
    """
    try:
        resp = requests.get(
            f"{API_BASE}/api/recordings/worker-config",
            headers={"X-API-Key": API_KEY},
            timeout=10,
        )
        resp.raise_for_status()
        data = resp.json()
        cameras = data.get("cameras")
        if not isinstance(cameras, list):
            raise ValueError("worker-config response missing cameras list")
        return cameras
    except Exception as exc:
        log.warning("Could not fetch recording config: %s", exc)
        return None


# ==========================================================
# AUTO-DELETION
# ==========================================================

def _delete_old_segments(camera_id: int, retention_days: int):
    """Delete MP4 segments older than retention_days for one camera."""
    cam_dir = os.path.join(RECORDING_DIR, str(camera_id))
    if not os.path.isdir(cam_dir):
        return

    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    deleted_files = 0
    deleted_bytes = 0

    for date_folder in os.listdir(cam_dir):
        date_path = os.path.join(cam_dir, date_folder)
        if not os.path.isdir(date_path):
            continue
        # Folder name is YYYY-MM-DD.
        try:
            folder_date = datetime.strptime(date_folder, "%Y-%m-%d").replace(
                tzinfo=timezone.utc
            )
        except ValueError:
            continue

        if folder_date >= cutoff:
            continue  # Keep this day — it's within retention.

        # Delete every MP4 in this folder.
        for fname in os.listdir(date_path):
            if not fname.endswith(".mp4"):
                continue
            fpath = os.path.join(date_path, fname)
            try:
                size = os.path.getsize(fpath)
                os.remove(fpath)
                deleted_files += 1
                deleted_bytes += size
            except OSError as exc:
                log.warning("Could not delete %s: %s", fpath, exc)

        # Remove the now-empty date folder.
        try:
            if not os.listdir(date_path):
                os.rmdir(date_path)
        except OSError:
            pass

    if deleted_files:
        log.info(
            "Camera %d: deleted %d segment(s) (%.1f MB) older than %d day(s)",
            camera_id, deleted_files, deleted_bytes / 1_048_576, retention_days,
        )


def _cleanup_all(cameras: dict):
    """Run auto-deletion for all currently enabled cameras."""
    for cam_id, cfg in cameras.items():
        try:
            _delete_old_segments(cam_id, cfg.get("retention_days", DEFAULT_RETENTION_DAYS))
        except Exception as exc:
            log.warning("Cleanup error for camera %d: %s", cam_id, exc)


# ==========================================================
# FFMPEG PROCESS WRAPPER
# ==========================================================

class CameraRecorder:
    """Manages a single ffmpeg process recording one RTSP camera.

    ffmpeg is configured to:
      - Transcode to browser-compatible H.264 (video only, scaled to 1080p).
      - Segment the output into fixed-length fragmented MP4 files, so each
        segment is independently playable even while it is still being
        written or if ffmpeg is killed mid-segment.
      - Name each segment {HH-MM-SS}.mp4 using strftime.

    Midnight crossing is handled by restarting the ffmpeg process when the
    date changes — the worker monitors the current date in _run_loop and
    forces a restart so the new day's segments land in the new date folder.
    """

    def __init__(self, camera_id: int, camera_name: str, rtsp_url: str,
                 segment_minutes: int, retention_days: int):
        self.camera_id      = camera_id
        self.camera_name    = camera_name
        self.rtsp_url       = rtsp_url
        self.segment_minutes = max(1, segment_minutes)
        self.retention_days = retention_days

        self._proc: subprocess.Popen = None
        self._thread: threading.Thread = None
        self._stop_event = threading.Event()
        self._current_date: str = ""

    # ------------------------------------------------------------------
    def start(self):
        """Start the recording thread."""
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop,
            name=f"recorder-cam{self.camera_id}",
            daemon=True,
        )
        self._thread.start()
        log.info("Recording started: camera %d (%s)", self.camera_id, self.camera_name)

    def stop(self):
        """Signal the recording thread to stop and kill ffmpeg."""
        self._stop_event.set()
        self._kill_proc()
        if self._thread:
            self._thread.join(timeout=15)
        log.info("Recording stopped: camera %d (%s)", self.camera_id, self.camera_name)

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    # ------------------------------------------------------------------
    def _kill_proc(self):
        """Terminate the ffmpeg process gracefully, then forcefully."""
        if self._proc is None:
            return
        try:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=3)
        except Exception as exc:
            log.warning("Error killing ffmpeg for camera %d: %s",
                        self.camera_id, exc)
        finally:
            self._proc = None

    def _build_ffmpeg_cmd(self, ffmpeg_bin: str, out_dir: str,
                          segment_seconds: int) -> list:
        """Build the ffmpeg command for segment recording.

        Uses the segment muxer, re-encoding to H.264 for browser playback.
        Each segment is named {HH-MM-SS}.mp4 (strftime format) and is written
        as a fragmented MP4 so it is playable without a trailing index.
        reset_timestamps=1 makes each segment start at t=0 so the HTML5
        player can seek within a file.
        """
        out_pattern = os.path.join(out_dir, "%H-%M-%S.mp4")

        # Decode any percent-encoded characters in the URL (e.g. %40 → @).
        # ffmpeg does NOT decode these itself, so Admin%40123 would be sent
        # as the literal password and cause 401 Unauthorized.
        from urllib.parse import unquote
        rtsp_url = unquote(self.rtsp_url)

        # Cameras that enforce TLS on their RTSP port (rtsps://) use
        # self-signed certs. We must disable verification or ffmpeg refuses.
        tls_args = ["-tls_verify", "0"] if rtsp_url.lower().startswith("rtsps://") else []

        return [
            ffmpeg_bin,
            "-loglevel", "warning",
            # RTSP transport: try TCP first (more reliable than UDP for long sessions).
            "-rtsp_transport", "tcp",
        ] + tls_args + [
            # Input.
            "-i", rtsp_url,
            # Record video only. Some cameras expose audio codecs (for example
            # G.711/pcm_alaw) that MP4 cannot stream-copy; omitting audio keeps
            # the browser-compatible MP4 segment valid.
            # Transcode to browser-compatible H.264/AAC-free MP4. Video-only
            # keeps incompatible G.711/pcm_alaw camera audio out of the file.
            # Scaling to 1080p controls bitrate and browser/PC compatibility.
            "-map", "0:v:0",
            "-vf", "scale='min(1920,iw)':-2:force_original_aspect_ratio=decrease",
            "-c:v", "libx264",
            "-preset", "veryfast",
            "-tune", "zerolatency",
            "-pix_fmt", "yuv420p",
            "-b:v", "3000k",
            "-maxrate", "4500k",
            "-bufsize", "6000k",
            "-g", "60",
            # Segment muxer.
            "-f", "segment",
            "-segment_time", str(segment_seconds),
            "-segment_format", "mp4",
            # Write each segment as a fragmented MP4 (moov atom up front, media
            # in moof+mdat fragments). This is what makes every segment
            # independently playable — including the segment that is still
            # being written and any segment ffmpeg is killed in the middle of
            # (midnight rollover, config change, camera reconnect, stop).
            #
            # These flags MUST be passed via -segment_format_options: the
            # segment muxer does NOT forward a top-level -movflags to the inner
            # mp4 muxer, so a plain "-movflags ..." is silently dropped and the
            # moov atom only gets written on a clean finalization — leaving
            # every interrupted segment with "moov atom not found" (unplayable).
            "-segment_format_options",
            "movflags=+frag_keyframe+empty_moov+default_base_moof",
            "-reset_timestamps", "1",
            # strftime-based naming.
            "-strftime", "1",
            out_pattern,
        ]

    def _run_loop(self):
        """Main recording loop: start ffmpeg, monitor it, restart on failure."""
        try:
            ffmpeg_bin = _resolve_ffmpeg()
        except RuntimeError as exc:
            log.error("Camera %d: %s — recording disabled.", self.camera_id, exc)
            return

        segment_seconds = self.segment_minutes * 60

        while not self._stop_event.is_set():
            now = datetime.now()
            date_str = now.strftime("%Y-%m-%d")

            # Build output directory for today.
            out_dir = os.path.join(RECORDING_DIR, str(self.camera_id), date_str)
            try:
                os.makedirs(out_dir, exist_ok=True)
            except OSError as exc:
                log.error("Camera %d: cannot create output directory %s: %s",
                          self.camera_id, out_dir, exc)
                self._stop_event.wait(RESTART_DELAY_SECONDS)
                continue

            self._current_date = date_str
            cmd = self._build_ffmpeg_cmd(ffmpeg_bin, out_dir, segment_seconds)

            log.debug("Camera %d: launching ffmpeg (date=%s)", self.camera_id, date_str)
            try:
                self._proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    # Keep ffmpeg in its own process group so our SIGTERM
                    # reaches it cleanly on Linux/Mac.
                    start_new_session=(os.name != "nt"),
                )
            except Exception as exc:
                log.error("Camera %d: could not launch ffmpeg: %s", self.camera_id, exc)
                self._stop_event.wait(RESTART_DELAY_SECONDS)
                continue

            # Monitor the process — wake up every second to check:
            #   1. Has the date changed?  → restart so today's folder is used.
            #   2. Has ffmpeg exited?     → restart after a delay.
            #   3. Has stop been requested?
            while not self._stop_event.is_set():
                try:
                    ret = self._proc.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    ret = None  # Still running.

                # Date changed → force a restart to use the new date folder.
                new_date = datetime.now().strftime("%Y-%m-%d")
                if new_date != self._current_date:
                    log.info("Camera %d: midnight rollover → restarting ffmpeg",
                             self.camera_id)
                    self._kill_proc()
                    break  # Restart loop will pick up new date.

                if ret is not None:
                    # ffmpeg exited on its own.
                    stderr_tail = ""
                    try:
                        raw = self._proc.stderr.read(2000) if self._proc.stderr else b""
                        stderr_tail = raw.decode("utf-8", errors="replace").strip()
                    except Exception:
                        pass
                    self._proc = None
                    if not self._stop_event.is_set():
                        log.warning(
                            "Camera %d: ffmpeg exited (code %d). "
                            "Restarting in %ds. Last output: %s",
                            self.camera_id, ret, RESTART_DELAY_SECONDS,
                            stderr_tail[-300:] if stderr_tail else "(none)",
                        )
                        self._stop_event.wait(RESTART_DELAY_SECONDS)
                    break  # Restart loop.

            if self._stop_event.is_set():
                self._kill_proc()
                break


# ==========================================================
# WORKER STATE
# ==========================================================

# camera_id → CameraRecorder
_recorders: dict[int, CameraRecorder] = {}
_recorders_lock = threading.Lock()
_shutdown = threading.Event()


def _apply_config(new_cameras: list):
    """Diff the new camera list against running recorders and start/stop as needed."""
    new_map = {
        cam["camera_id"]: cam
        for cam in new_cameras
        if cam.get("rtsp_url")  # Skip cameras with no RTSP URL.
    }

    with _recorders_lock:
        current_ids = set(_recorders.keys())
        new_ids     = set(new_map.keys())

        # Stop recorders that are no longer in the enabled list.
        for cam_id in current_ids - new_ids:
            log.info("Camera %d removed from recording — stopping.", cam_id)
            _recorders[cam_id].stop()
            del _recorders[cam_id]

        # Start recorders for newly enabled cameras.
        for cam_id in new_ids - current_ids:
            cam = new_map[cam_id]
            rec = CameraRecorder(
                camera_id      = cam_id,
                camera_name    = cam.get("camera_name", f"cam_{cam_id}"),
                rtsp_url       = cam["rtsp_url"],
                segment_minutes= cam.get("segment_minutes", DEFAULT_SEGMENT_MINUTES),
                retention_days = cam.get("retention_days", DEFAULT_RETENTION_DAYS),
            )
            _recorders[cam_id] = rec
            rec.start()

        # Update config for cameras that stayed enabled (segment/retention may
        # have changed). We do NOT restart the recorder for a retention change
        # (auto-deletion picks it up on the next sweep). We DO restart it if
        # the segment length changed, because that is baked into the ffmpeg cmd.
        for cam_id in current_ids & new_ids:
            cam = new_map[cam_id]
            rec = _recorders[cam_id]
            rec.retention_days = cam.get("retention_days", DEFAULT_RETENTION_DAYS)
            new_seg = cam.get("segment_minutes", DEFAULT_SEGMENT_MINUTES)
            if new_seg != rec.segment_minutes:
                log.info("Camera %d: segment_minutes changed %d→%d — restarting.",
                         cam_id, rec.segment_minutes, new_seg)
                rec.segment_minutes = new_seg
                rec.stop()
                rec.start()

            # Also restart dead recorders (a camera that crashed but is still
            # in the enabled list).
            if not rec.is_running():
                log.warning("Camera %d recorder is dead — restarting.", cam_id)
                rec.start()


def _stop_all():
    """Gracefully stop all recorders (called on SIGINT / SIGTERM)."""
    with _recorders_lock:
        for cam_id, rec in list(_recorders.items()):
            rec.stop()
        _recorders.clear()
    log.info("All recorders stopped.")


# ==========================================================
# SIGNAL HANDLING
# ==========================================================

def _handle_signal(signum, frame):
    log.info("Received signal %s — shutting down...", signum)
    _shutdown.set()


signal.signal(signal.SIGINT,  _handle_signal)
signal.signal(signal.SIGTERM, _handle_signal)


# ==========================================================
# MAIN LOOP
# ==========================================================

def main():
    log.info("=" * 60)
    log.info("  Baldota AI Security — Recording Worker")
    log.info("=" * 60)
    log.info("  API base   : %s", API_BASE)
    log.info("  Recording  : %s", RECORDING_DIR)
    log.info("  Segment    : %d min", DEFAULT_SEGMENT_MINUTES)
    log.info("  Retention  : %d days (default)", DEFAULT_RETENTION_DAYS)
    log.info("  Config poll: every %ds", CONFIG_REFRESH_SECONDS)
    log.info("  Cleanup    : every %ds", CLEANUP_INTERVAL_SECONDS)
    log.info("=" * 60)

    if not API_KEY:
        log.error("INGEST_API_KEY is not set in .env — cannot authenticate with the API.")
        sys.exit(1)

    try:
        os.makedirs(RECORDING_DIR, exist_ok=True)
    except OSError as exc:
        log.error("Cannot create RECORDING_DIR %s: %s", RECORDING_DIR, exc)
        sys.exit(1)

    # Verify ffmpeg is available before entering the loop.
    try:
        ffmpeg = _resolve_ffmpeg()
        log.info("  ffmpeg     : %s", ffmpeg)
    except RuntimeError as exc:
        log.error("%s", exc)
        sys.exit(1)

    last_config_fetch = 0.0
    last_cleanup      = 0.0

    while not _shutdown.is_set():
        now = time.time()

        # --- Re-read config and apply ---
        if now - last_config_fetch >= CONFIG_REFRESH_SECONDS:
            cameras = _fetch_config()
            if cameras is not None:
                _apply_config(cameras)
            last_config_fetch = now

            # Rebuild current camera map for cleanup.
            with _recorders_lock:
                current_cameras = {
                    cam_id: {
                        "retention_days": rec.retention_days,
                        "segment_minutes": rec.segment_minutes,
                    }
                    for cam_id, rec in _recorders.items()
                }

        # --- Auto-deletion sweep ---
        if now - last_cleanup >= CLEANUP_INTERVAL_SECONDS:
            # Also clean up cameras that may have been disabled but left files.
            all_cam_dirs = {}
            if os.path.isdir(RECORDING_DIR):
                for entry in os.listdir(RECORDING_DIR):
                    if entry.isdigit():
                        cam_id = int(entry)
                        all_cam_dirs[cam_id] = current_cameras.get(
                            cam_id, {"retention_days": DEFAULT_RETENTION_DAYS}
                        )
            _cleanup_all(all_cam_dirs)
            last_cleanup = now

        _shutdown.wait(timeout=5)

    # --- Graceful shutdown ---
    _stop_all()
    log.info("Recording worker exited cleanly.")


if __name__ == "__main__":
    main()
