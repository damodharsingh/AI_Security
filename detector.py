#!/usr/bin/env python
# =========================================================================
# Baldota AI Security Surveillance Platform - standalone detection worker
# =========================================================================
# This is the ONLY new Python file for the AI features. It runs as its own
# process (python detector.py), completely separate from the web tier in
# main.py, and talks to it over HTTP only:
#
#   1. GET  /api/detection/config   -> which cameras + features are enabled,
#                                       their coverage ROIs and tunables, and
#                                       the credentialed RTSP URLs.
#   2. POST /api/alerts/ingest      -> one detection per real event, exactly the
#                                       contract the platform already had for an
#                                       external AI service. The incident model
#                                       on the server side folds repeats, so a
#                                       restricted-area intrusion (or a PPE
#                                       violation) raises ONE alert covering
#                                       everyone in view at once, not one alert
#                                       per person, and stays a single incident
#                                       while the people remain.
#
# Both authenticate with the same X-API-Key (INGEST_API_KEY in .env).
#
# ---- HOW GPU LOAD IS KEPT LOW (the important part) ----------------------
#   * Shared models. The seven features do not need seven models. One general
#     COCO model (person + vehicle) powers restricted-area, crowd AND illegal
#     parking. Only PPE, fire and weapon need their own model. Theft uses no
#     neural network at all (classical region-change detection).
#   * Batched inference. Every camera that needs a given model is run in ONE
#     forward pass (a batch), not one call per camera. Same GPU efficiency as
#     stitching cameras into a mosaic, but WITHOUT throwing away resolution, so
#     small things (a knife, a missing helmet) are still visible.
#   * Frame-skipping. Security events do not need 30 fps; the worker samples a
#     few frames a second (DETECTOR_FPS), which cuts load several-fold.
#   * Gating. A model is only ever run on a camera that has a feature needing it
#     switched on, and detections are filtered to the drawn ROI.
#   * Latest-frame capture. Each RTSP feed is read on its own thread that keeps
#     only the newest frame, so a slow model never backs up a decode queue.
#
# ---- MODELS (offline) ---------------------------------------------------
# All weights load from the local MODELS_DIR (default ./models). Nothing is
# fetched at runtime once the .pt files are in place. See models/README for
# where to get each one. If a weight file is missing, the features that need it
# are skipped with a warning and the rest keep running.
# =========================================================================

import logging
import os
import re
import sys
import math
import threading
import time
import uuid
from collections import defaultdict
from datetime import datetime, timezone

import numpy as np

try:
    import cv2
except ImportError:
    print("OpenCV is required: pip install opencv-python", file=sys.stderr)
    raise

try:
    import requests
except ImportError:
    print("requests is required: pip install requests", file=sys.stderr)
    raise

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


# ==========================================================
# CONFIGURATION (from .env / environment)
# ==========================================================

def _env(name, default=None):
    val = os.environ.get(name)
    return val if val not in (None, "") else default


def _env_int(name, default):
    try:
        return int(str(_env(name, default)).strip())
    except (TypeError, ValueError):
        return int(default)


def _env_float(name, default):
    try:
        return float(str(_env(name, default)).strip())
    except (TypeError, ValueError):
        return float(default)


def _env_bool(name, default):
    val = _env(name)
    if val is None or val == "":
        return default
    return str(val).strip().lower() in ("1", "true", "yes", "on")


BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Where the web tier lives. The worker calls it over loopback by default
# because today they share a host; point this at the server when the worker
# moves to its own GPU box.
API_BASE = _env("DETECTOR_API_BASE", "http://127.0.0.1:8000").rstrip("/")
API_KEY = _env("INGEST_API_KEY")

# The web tier writes snapshots here too; a shared local folder is enough while
# both run on one machine. Must match SNAPSHOT_DIR in main.py.
SNAPSHOT_DIR = _env("SNAPSHOT_DIR", os.path.join(BASE_DIR, "snapshots"))
MODELS_DIR = _env("MODELS_DIR", os.path.join(BASE_DIR, "models"))

# The worker writes a continuously-updated annotated JPEG per camera here (the
# live frame with current detection boxes drawn). The web tier streams these as
# the live feed, so what the browser shows matches what the models see. Must
# match LIVE_FRAME_DIR in main.py.
LIVE_FRAME_DIR = _env("LIVE_FRAME_DIR", os.path.join(SNAPSHOT_DIR, "live"))
# Cap the width of the live annotated frame (keeps bandwidth sane on 4K feeds).
LIVE_MAX_WIDTH = _env_int("DETECTOR_LIVE_MAX_WIDTH", 960)

# torch device string. "cuda:0" on the A4500 / Blackwell; "cpu" as a fallback.
DEVICE = _env("DETECTOR_DEVICE", "cuda:0")

# How many frames per second per camera to actually analyse.
DETECTOR_FPS = _env_float("DETECTOR_FPS", 4.0)
# Inference image size handed to the models.
IMG_SIZE = _env_int("DETECTOR_IMG_SIZE", 640)

# --- Adaptive FPS scheduling ------------------------------------------------
# When enabled, cameras are scheduled individually rather than all cameras
# running at the same fixed DETECTOR_FPS. This keeps FPS constant for active
# cameras even as the total camera count grows.
#
# Three tiers:
#   ACTIVE  - camera raised an alert within ADAPTIVE_ACTIVE_WINDOW seconds.
#             Gets the highest FPS (DETECTOR_FPS * ADAPTIVE_ACTIVE_MULT).
#   NORMAL  - default rate (DETECTOR_FPS).
#   IDLE    - no detections for ADAPTIVE_IDLE_AFTER seconds.
#             Gets ADAPTIVE_IDLE_FPS. Minimum 1 FPS (always runs at least
#             once per second so a sudden event is never missed for long).
#
# Example with 100 cameras, batch=16:
#   All at 4 FPS  : 7 passes × 68ms = 476ms → only 2.1 FPS (overloaded)
#   Adaptive mix  : 10 active @ 8 FPS, 50 normal @ 4 FPS, 40 idle @ 1 FPS
#                   avg ~3.2 FPS/cam, effective tick load ~40% of full rate
#                   → tick fits in budget → all active cameras get full FPS
#
# Safety: fire cameras are never reduced below ADAPTIVE_FIRE_MIN_FPS
#         regardless of idle state. Camera tampering always runs (classical,
#         not affected by FPS scheduling).
ADAPTIVE_FPS_ENABLED   = _env_bool("DETECTOR_ADAPTIVE_FPS", True)
ADAPTIVE_ACTIVE_WINDOW = _env_float("DETECTOR_ADAPTIVE_ACTIVE_WINDOW", 30.0)
ADAPTIVE_ACTIVE_MULT   = _env_float("DETECTOR_ADAPTIVE_ACTIVE_MULT",   2.0)
ADAPTIVE_IDLE_AFTER    = _env_float("DETECTOR_ADAPTIVE_IDLE_AFTER",    60.0)
ADAPTIVE_IDLE_FPS      = _env_float("DETECTOR_ADAPTIVE_IDLE_FPS",      1.0)
ADAPTIVE_FIRE_MIN_FPS  = _env_float("DETECTOR_ADAPTIVE_FIRE_MIN_FPS",  2.0)

# Maximum images sent to a model in ONE forward pass. Bounds peak VRAM (the
# dominant cost at scale) AND must be <= the TensorRT engine's max batch
# (tools/export_engines.py exports with batch=8). If you raise this, re-export
# the engines with the same batch or they will reject the larger batch.
DETECTOR_BATCH_CHUNK = max(1, _env_int("DETECTOR_BATCH_CHUNK", 8))
# How often to re-read the enabled-camera config from the server.
CONFIG_REFRESH_SECONDS = _env_int("DETECTOR_CONFIG_REFRESH", 30)
# Do not POST more than one detection per tracked object more often than this,
# so a person standing still for a minute is a handful of POSTs, not hundreds.
# (The server folds them into one incident regardless; this just saves traffic.)
POST_INTERVAL_SECONDS = _env_float("DETECTOR_POST_INTERVAL", 8.0)
# A tracked object is forgotten this many seconds after it was last seen.
TRACK_TTL_SECONDS = _env_float("DETECTOR_TRACK_TTL", 3.0)
# Default confidence floor when a feature/model does not set its own.
DEFAULT_CONF = _env_float("DETECTOR_DEFAULT_CONF", 0.40)

# --- Illegal parking: smart, one-alert-per-vehicle behaviour --------------
# Parked vehicles are matched between frames by position, so a vehicle that
# simply stays put is alerted ONCE, never again; only a genuinely new vehicle
# raises a fresh alert. When a new vehicle appears the worker samples a short
# burst of frames and keeps just the single sharpest (highest average
# confidence) one, so the stored alert carries the best screenshot.
#   PARK_MATCH_IOU      - two boxes this similar are treated as the same vehicle
#   PARK_FORGET_SECONDS - a known vehicle unseen this long is considered gone
#                         (detection flicker shorter than this never re-alerts)
#   PARK_CAPTURE_SECONDS- how long to gather candidate frames before posting
PARK_MATCH_IOU = _env_float("DETECTOR_PARK_MATCH_IOU", 0.3)
PARK_FORGET_SECONDS = _env_float("DETECTOR_PARK_FORGET", 10.0)
PARK_CAPTURE_SECONDS = _env_float("DETECTOR_PARK_CAPTURE", 2.0)
# Two-wheelers (bicycles, motorcycles) are small and the COCO model scores them
# lower than cars, so the normal parking confidence floor silently drops many of
# them. Parking therefore applies a gentler floor to two-wheelers only (never
# stricter than the feature's own floor), so bikes are actually picked up.
PARK_TWO_WHEELER_CONF = _env_float("DETECTOR_PARK_TWO_WHEELER_CONF", 0.25)

# --- Camera tampering: always-on, classical (no neural model) -------------
# Runs on EVERY active camera regardless of which features are toggled on. It
# compares each frame against a slowly-adapting baseline of the camera's normal
# view and flags three conditions, each of which must be SUSTAINED for a few
# seconds so a person briefly passing the lens or a momentary blur never fires:
#   blocked   - the lens is covered/painted: the frame goes very dark and/or
#               very uniform (little texture).
#   defocused - the image is far blurrier than the camera's normal sharpness.
#   scene     - the camera was moved/turned: the whole view differs sharply
#               from the established baseline.
# TAMPER_SUSTAIN_SECONDS keeps a condition from firing until it has held; the
# baseline adapts only while the view looks normal, so real tampering does not
# get "learned" as the new normal.
TAMPER_SUSTAIN_SECONDS = _env_float("DETECTOR_TAMPER_SUSTAIN", 6.0)
TAMPER_ANALYZE_INTERVAL = _env_float("DETECTOR_TAMPER_INTERVAL", 1.0)  # seconds between checks
TAMPER_DARK_MEAN = _env_float("DETECTOR_TAMPER_DARK_MEAN", 22.0)       # 0-255 mean below = dark
TAMPER_UNIFORM_STD = _env_float("DETECTOR_TAMPER_UNIFORM_STD", 12.0)   # pixel std below = featureless
TAMPER_BLUR_RATIO = _env_float("DETECTOR_TAMPER_BLUR_RATIO", 0.35)     # sharpness < ratio*baseline = blur
TAMPER_SCENE_DIFF = _env_float("DETECTOR_TAMPER_SCENE_DIFF", 0.45)     # 0-1 frame diff above = moved

# --- Vehicle collision: motion-heuristic tuning ---------------------------
# The behavioural half of the hybrid collision detector. Two tracked vehicles
# that were approaching each other, then overlap, then show an abrupt velocity
# change (the impact "jerk") score as a collision. All distances are normalised
# by vehicle size so the thresholds are scale-invariant.
#   COLLISION_OVERLAP_IOU  - boxes overlapping at least this much = contact
#   COLLISION_JERK         - sudden speed change (body-widths/s^2) = impact
#   COLLISION_FORGET_SECONDS - a collision event is "the same accident" for this
#                            long, so the wreck sitting there is not re-alerted
COLLISION_OVERLAP_IOU = _env_float("DETECTOR_COLLISION_OVERLAP_IOU", 0.15)
COLLISION_JERK = _env_float("DETECTOR_COLLISION_JERK", 1.4)
COLLISION_FORGET_SECONDS = _env_float("DETECTOR_COLLISION_FORGET", 30.0)

# --- INT8 engine selection ---------------------------------------------------
# When True, the detector prefers an _int8.engine (INT8 quantized, ~half the
# VRAM of FP16) over the .engine (FP16) when loading each model. Falls back to
# FP16 then .pt transparently if the INT8 engine is absent or fails to load.
# Build INT8 engines with:  python tools/export_engines.py --int8
DETECTOR_USE_INT8 = _env_bool("DETECTOR_USE_INT8", False)

# --- Fire/smoke pre-filter gate (classical, saves fire-model VRAM) -------------
# A cheap classical HSV colour + temporal-motion check runs on every frame
# BEFORE the fire model. Only frames the pre-filter flags as suspicious are sent
# to the neural fire model, so the model (and its VRAM cost) is skipped on the
# majority of clean frames. Tuned for HIGH RECALL (never miss real fire/smoke);
# false positives just mean the model runs unnecessarily, which is the current
# behaviour anyway. A forced check every FORCE_INTERVAL seconds is a safety net
# so a fire the colour gate misses is still caught within that interval.
FIRE_PREFILTER_ENABLED = _env_bool("DETECTOR_FIRE_PREFILTER", True)
# Fire colour mask saturation threshold (HSV S channel, 0-255). Lower = more
# permissive (catches dim/desaturated fire but more false positives). The
# default 70 was chosen by threshold sweep on 192 real fire snapshots: 99.5%
# fire recall with 43% non-fire skip rate.
FIRE_PREFILTER_FIRE_S = _env_int("DETECTOR_FIRE_PREFIRE_S", 70)
# Fire colour mask brightness threshold (HSV V channel, 0-255).
FIRE_PREFILTER_FIRE_V = _env_int("DETECTOR_FIRE_PREFIRE_V", 110)
# Minimum fire-colour area as a fraction of the frame (0.005 = 0.5%).
FIRE_PREFILTER_FIRE_AREA = _env_float("DETECTOR_FIRE_PREFIRE_AREA", 0.005)
# Minimum flicker ratio (fraction of fire-mask pixels that changed between
# frames). Catches fires where the colour is borderline but the temporal
# change confirms something is happening.
FIRE_PREFILTER_FLICKER = _env_float("DETECTOR_FIRE_PREFLICKER", 0.003)
# Minimum gray-region area as a fraction of the frame for smoke.
FIRE_PREFILTER_SMOKE_AREA = _env_float("DETECTOR_FIRE_PRESMOKE_AREA", 0.02)
# Minimum mean temporal motion within gray regions (0-1) for smoke.
FIRE_PREFILTER_SMOKE_MOTION = _env_float("DETECTOR_FIRE_PRESMOKE_MOTION", 0.03)
# Force a model check at least this often regardless of the pre-filter (seconds).
# Short interval so a fire the colour gate misses is caught within 15 seconds.
FIRE_PREFILTER_FORCE_INTERVAL = _env_float("DETECTOR_FIRE_PREFORCE", 15.0)

# Model weight filenames inside MODELS_DIR. Override any of these in .env if you
# drop in a differently-named .pt file.
MODEL_FILES = {
    "coco": _env("MODEL_COCO", "yolov8s.pt"),
    "ppe": _env("MODEL_PPE", "ppe.pt"),
    "fire": _env("MODEL_FIRE", "fire.pt"),
    "weapon": _env("MODEL_WEAPON", "weapon.pt"),
    # Trained accident detector for vehicle collision (classes accident/vehicle).
    # Supplied offline. Fused with the motion heuristic in CollisionDetector.
    "accident": _env("MODEL_ACCIDENT", "accident.pt"),
    # Pose model for abnormal-activity (action recognition). A standard YOLO
    # pose model: like the COCO model it can be auto-fetched by name if the file
    # is not present locally. yolo11m-pose balances accuracy and speed; drop in
    # a larger -x variant for more accuracy or -s for more cameras per GPU.
    "pose": _env("MODEL_POSE", "yolo11m-pose.pt"),
    # Face detector: crops the clearest face of each person in an activity so an
    # employee face database can name them later. Must be supplied offline.
    "face": _env("MODEL_FACE", "face.pt"),
    # OPTIONAL future upgrade: a trained skeleton-action classifier. When a file
    # is present here the action logic uses it instead of the built-in
    # keypoint-motion heuristic -- no other code changes needed.
    "action": _env("MODEL_ACTION", "action.pt"),
}

# Models Ultralytics may fetch by name when the local file is absent (small,
# ubiquitous official weights). Everything else must be supplied offline.
AUTO_FETCH_MODELS = {"coco", "pose"}

# COCO class ids we care about.
COCO_PERSON = 0
COCO_VEHICLES = {2, 3, 5, 7}  # car, motorcycle, bus, truck
# Two-wheelers are their own group: a "bike" can be a pedal bicycle (COCO 1) or
# a motorcycle (COCO 3). They are physically small, so the detector scores them
# lower than a car and they fall under a plain confidence floor more often.
COCO_TWO_WHEELERS = {1, 3}  # bicycle, motorcycle
# Illegal parking must catch two-wheelers too, so it uses a wider set than the
# default vehicle group -- it adds the pedal bicycle that COCO_VEHICLES omits.
PARKING_VEHICLES = COCO_VEHICLES | {1}  # + bicycle

# COCO-17 keypoint indices (the layout every YOLO pose model uses). Named so the
# action classifier reads clearly instead of using magic numbers.
KP_NOSE = 0
KP_L_SHOULDER, KP_R_SHOULDER = 5, 6
KP_L_HIP, KP_R_HIP = 11, 12
KP_L_KNEE, KP_R_KNEE = 13, 14
KP_L_ANKLE, KP_R_ANKLE = 15, 16

# Per-feature box colours (BGR) for the live annotated feed.
FEATURE_COLORS = {
    "no_ppe": (0, 140, 255),          # orange
    "fire": (0, 0, 255),              # red
    "smoke": (150, 150, 150),         # grey
    "weapon": (0, 0, 255),            # red
    "restricted_area": (0, 90, 255),  # deep orange
    "crowd": (255, 0, 200),           # magenta
    "illegal_parking": (0, 215, 255), # yellow
    "theft": (255, 90, 0),            # blue
    "abnormal_activity": (0, 0, 220), # red (danger)
    "vehicle_collision": (0, 0, 255), # red (critical)
}

logging.basicConfig(
    level=getattr(logging, _env("LOG_LEVEL", "INFO").upper(), logging.INFO),
    format="[%(asctime)s] %(levelname)s detector: %(message)s",
)
log = logging.getLogger("detector")


def utcnow_iso():
    return datetime.now(timezone.utc).isoformat()


# ==========================================================
# MODEL MANAGER  (lazy, offline, shared across cameras)
# ==========================================================

class ModelManager:
    """Loads each YOLO model once, on first use, from the local models folder.

    A missing weight file disables only the features that need it; everything
    else keeps working. Ultralytics/torch are imported lazily so the file can be
    inspected without a GPU stack installed.
    """

    def __init__(self):
        self._models = {}
        self._unavailable = set()
        self._YOLO = None

    def _ensure_ultralytics(self):
        if self._YOLO is None:
            from ultralytics import YOLO  # imported here so import cost is paid once
            self._YOLO = YOLO
        return self._YOLO

    def get(self, key):
        """Return a loaded model for `key`, or None if its weights are missing."""
        if key in self._models:
            return self._models[key]
        if key in self._unavailable:
            return None

        filename = MODEL_FILES.get(key)
        if not filename:
            self._unavailable.add(key)
            log.warning("No weight filename configured for model '%s'", key)
            return None

        path = filename if os.path.isabs(filename) else os.path.join(MODELS_DIR, filename)
        # A few official models (COCO, pose) may be fetched by name by
        # Ultralytics if not present locally -- they are small, ubiquitous
        # downloads. Every other model must be supplied offline.
        if not os.path.exists(path) and key not in AUTO_FETCH_MODELS:
            self._unavailable.add(key)
            log.warning("Model '%s' disabled: weight file not found at %s", key, path)
            return None
        # For an auto-fetchable model given as a bare name, hand Ultralytics the
        # name (not the models-dir path) so it downloads to its cache cleanly.
        if not os.path.exists(path) and key in AUTO_FETCH_MODELS and not os.path.isabs(filename):
            path = filename

        # Prefer a TensorRT engine if a sibling .engine exists -- ~2x faster and
        # ~3x lower VRAM than the .pt. When DETECTOR_USE_INT8 is enabled, look for
        # an _int8.engine first (INT8 quantized, ~half the VRAM of FP16), then
        # fall back to the FP16 .engine, then to the .pt. Engines are pinned to
        # the GPU/TensorRT/CUDA they were built on, so a wrong-box engine must
        # never kill detection: fall back transparently on any load error.
        fp16_engine = os.path.splitext(path)[0] + ".engine"
        int8_engine = os.path.splitext(path)[0] + "_int8.engine"
        if DETECTOR_USE_INT8 and os.path.exists(int8_engine):
            engine_path = int8_engine
            log.info("Model '%s': using INT8 engine %s", key, os.path.basename(int8_engine))
        elif os.path.exists(fp16_engine):
            engine_path = fp16_engine
        else:
            engine_path = None
        use_engine = engine_path is not None
        YOLO = self._ensure_ultralytics()

        def _load(p):
            m = YOLO(p)
            # TensorRT/ONNX engines are already bound to a device and reject
            # .to(); predict() uses device=DEVICE anyway. Only PyTorch .pt
            # models need to be moved to the GPU explicitly.
            if not p.endswith(".engine"):
                m.to(DEVICE)
            return m

        # Build the load-candidate list in priority order:
        #   INT8 engine -> FP16 engine -> .pt
        # Each candidate is tried in turn; the first that loads wins. This means
        # a stale INT8 engine silently falls back to FP16, and a stale FP16
        # engine falls back to the .pt, so a wrong-box engine never kills
        # detection.
        candidates = []
        if use_engine and engine_path:
            candidates.append(engine_path)
            # If we selected INT8, the FP16 engine is the next fallback.
            if engine_path.endswith("_int8.engine") and os.path.exists(fp16_engine):
                candidates.append(fp16_engine)
        candidates.append(path)   # .pt is always the last resort

        last_exc = None
        for cand in candidates:
            try:
                model = _load(cand)
                self._models[key] = model
                if cand.endswith("_int8.engine"):
                    precision = "INT8"
                elif cand.endswith(".engine"):
                    precision = "FP16"
                else:
                    precision = "PyTorch"
                src = os.path.basename(cand) if cand.endswith(".engine") else cand
                tag = "" if cand == candidates[0] else " (fallback)"
                log.info("Loaded model '%s' [%s] from %s on %s%s",
                         key, precision, src, DEVICE, tag)
                return model
            except Exception as exc:
                last_exc = exc
                if cand != candidates[-1]:
                    log.warning("Failed to load %s (%s); trying next option...",
                                os.path.basename(cand) if cand.endswith(".engine") else cand,
                                exc)
        self._unavailable.add(key)
        log.warning("Model '%s' disabled: failed to load (%s)", key, last_exc)
        return None

    def infer_batch(self, key, frames, conf):
        """Run batched forward passes, chunked to bound VRAM. Returns a list of
        per-frame detections aligned with `frames`.

        Handles detector models (res.boxes) and classifier models (res.probs).
        The frames are split into DETECTOR_BATCH_CHUNK-sized chunks: this bounds
        peak VRAM (the dominant cost at scale) and keeps every batch within the
        TensorRT engine's max batch (16), which otherwise rejects larger batches.
        """
        model = self.get(key)
        if model is None or not frames:
            return [[] for _ in frames]

        names = getattr(model, "names", {}) or {}
        task = getattr(model, "task", "detect")
        out = []
        for i in range(0, len(frames), DETECTOR_BATCH_CHUNK):
            chunk = frames[i:i + DETECTOR_BATCH_CHUNK]
            try:
                results = model.predict(
                    chunk, imgsz=IMG_SIZE, conf=max(0.05, conf),
                    device=DEVICE, verbose=False,
                )
            except Exception as exc:
                log.warning("Inference failed for model '%s' (frames %d-%d): %s",
                            key, i, i + len(chunk) - 1, exc)
                out.extend([] for _ in chunk)
                continue
            for res, frame in zip(results, chunk):
                out.append(self._parse_detections(res, frame, task, names, conf))
        return out

    @staticmethod
    def _parse_detections(res, frame, task, names, conf):
        """Turn one Ultralytics result into a list of detection dicts.

        A classifier (e.g. an older fire model) emits a whole-frame probability;
        we synthesise a full-frame detection so the downstream ROI/tracking/alert
        pipeline works unchanged, with a "whole_frame" flag so the fire branch can
        skip the ROI centre-point check when no ROI was drawn.
        """
        dets = []
        if task == "classify":
            probs = getattr(res, "probs", None)
            if probs is not None:
                # top1 is the highest-confidence class index
                cls = int(probs.top1)
                c = float(probs.top1conf)
                if c >= conf:
                    fh, fw = frame.shape[:2]
                    dets.append({
                        "cls": cls,
                        "name": names.get(cls, str(cls)),
                        "conf": c,
                        "box": (0.0, 0.0, float(fw), float(fh)),
                        "whole_frame": True,
                    })
        else:
            boxes = getattr(res, "boxes", None)
            if boxes is not None:
                for b in boxes:
                    cls = int(b.cls[0])
                    xyxy = b.xyxy[0].tolist()
                    dets.append({
                        "cls": cls,
                        "name": names.get(cls, str(cls)),
                        "conf": float(b.conf[0]),
                        "box": (float(xyxy[0]), float(xyxy[1]),
                                float(xyxy[2]), float(xyxy[3])),
                    })
        return dets

    def infer_pose(self, frames, conf):
        """Run the pose model batched (chunked). Returns a list (per frame) of
        persons.

        Each person is {box=(x1,y1,x2,y2), conf, keypoints=[(x,y,v), ...]} where
        keypoints is the COCO-17 layout (x,y in pixels, v = visibility 0..1).
        Chunked to bound VRAM and stay within the engine's max batch.
        Returns [] per frame if the pose model is unavailable.
        """
        model = self.get("pose")
        if model is None or not frames:
            return [[] for _ in frames]
        out = []
        for i in range(0, len(frames), DETECTOR_BATCH_CHUNK):
            chunk = frames[i:i + DETECTOR_BATCH_CHUNK]
            try:
                results = model.predict(
                    chunk, imgsz=IMG_SIZE, conf=max(0.05, conf),
                    device=DEVICE, verbose=False,
                )
            except Exception as exc:
                log.warning("Pose inference failed (frames %d-%d): %s",
                            i, i + len(chunk) - 1, exc)
                out.extend([] for _ in chunk)
                continue
            for res in results:
                persons = []
                boxes = getattr(res, "boxes", None)
                kpts = getattr(res, "keypoints", None)
                if boxes is not None and kpts is not None:
                    xy = getattr(kpts, "xy", None)      # (N,17,2) pixel coords
                    conf_arr = getattr(kpts, "conf", None)  # (N,17) visibility
                    for idx, b in enumerate(boxes):
                        xyxy = b.xyxy[0].tolist()
                        person_kps = []
                        if xy is not None and idx < len(xy):
                            pts = xy[idx].tolist()
                            vis = conf_arr[idx].tolist() if conf_arr is not None else [1.0] * len(pts)
                            for j, (px, py) in enumerate(pts):
                                person_kps.append((float(px), float(py),
                                                   float(vis[j]) if j < len(vis) else 0.0))
                        persons.append({
                            "box": (float(xyxy[0]), float(xyxy[1]),
                                    float(xyxy[2]), float(xyxy[3])),
                            "conf": float(b.conf[0]),
                            "keypoints": person_kps,
                        })
                out.append(persons)
        return out

    def infer_faces(self, frame, conf=0.35):
        """Detect faces in a single frame. Returns [{box, conf}, ...].

        Used to crop the clearest face of a person involved in an activity.
        Returns [] if the face model is unavailable, so the activity still
        alerts (just without a face crop) when no face model is installed.
        """
        model = self.get("face")
        if model is None or frame is None:
            return []
        try:
            results = model.predict(frame, imgsz=IMG_SIZE, conf=conf,
                                    device=DEVICE, verbose=False)
        except Exception as exc:
            log.warning("Face inference failed: %s", exc)
            return []
        faces = []
        for res in results:
            boxes = getattr(res, "boxes", None)
            if boxes is not None:
                for b in boxes:
                    xyxy = b.xyxy[0].tolist()
                    faces.append({
                        "box": (float(xyxy[0]), float(xyxy[1]),
                                float(xyxy[2]), float(xyxy[3])),
                        "conf": float(b.conf[0]),
                    })
        return faces


# ==========================================================
# GEOMETRY / ROI helpers
# ==========================================================

def point_in_poly(x, y, poly):
    """Ray-casting point-in-polygon. `poly` is a list of (px, py) pixels."""
    inside = False
    n = len(poly)
    j = n - 1
    for i in range(n):
        xi, yi = poly[i]
        xj, yj = poly[j]
        if ((yi > y) != (yj > y)) and \
                (x < (xj - xi) * (y - yi) / (yj - yi + 1e-9) + xi):
            inside = not inside
        j = i
    return inside


def roi_to_pixels(roi, w, h):
    """Convert a normalised ROI (list of [x,y] in 0..1) to a pixel polygon."""
    if not roi:
        return None
    return [(pt[0] * w, pt[1] * h) for pt in roi]


def box_anchor(box, mode="bottom"):
    """A representative point of a detection box for the inside-ROI test."""
    x1, y1, x2, y2 = box
    cx = (x1 + x2) / 2.0
    if mode == "bottom":      # feet of a person / base of a vehicle
        return cx, y2
    return cx, (y1 + y2) / 2.0


def det_in_roi(box, poly, anchor="bottom"):
    if poly is None:
        return True
    ax, ay = box_anchor(box, anchor)
    return point_in_poly(ax, ay, poly)


def iou(a, b):
    ax1, ay1, ax2, ay2 = a
    bx1, by1, bx2, by2 = b
    ix1, iy1 = max(ax1, bx1), max(ay1, by1)
    ix2, iy2 = min(ax2, bx2), min(ay2, by2)
    iw, ih = max(0.0, ix2 - ix1), max(0.0, iy2 - iy1)
    inter = iw * ih
    if inter <= 0:
        return 0.0
    area_a = (ax2 - ax1) * (ay2 - ay1)
    area_b = (bx2 - bx1) * (by2 - by1)
    return inter / (area_a + area_b - inter + 1e-9)


# ==========================================================
# SIMPLE TRACKER  (stable object ids -> "one alert per object")
# ==========================================================

class Track:
    __slots__ = ("id", "box", "last_seen", "first_seen", "posted_at", "extra")

    def __init__(self, tid, box, now):
        self.id = tid
        self.box = box
        self.first_seen = now
        self.last_seen = now
        self.posted_at = 0.0
        self.extra = {}


class Tracker:
    """Greedy IoU tracker. One instance per (camera, feature).

    It is what turns a stream of per-frame boxes into stable object ids, so the
    server gets ONE incident per person/vehicle/weapon and a genuinely new
    object becomes a new incident.
    """

    def __init__(self, iou_threshold=0.3):
        self._tracks = {}
        self._next = 1
        self.iou_threshold = iou_threshold

    def update(self, boxes, now):
        """Match current boxes to tracks. Returns [(track, box), ...]."""
        # Expire stale tracks.
        for tid in [t for t, tr in self._tracks.items()
                    if now - tr.last_seen > TRACK_TTL_SECONDS]:
            del self._tracks[tid]

        assignments = []
        used = set()
        for box in boxes:
            best_tid, best_iou = None, self.iou_threshold
            for tid, tr in self._tracks.items():
                if tid in used:
                    continue
                score = iou(box, tr.box)
                if score >= best_iou:
                    best_iou, best_tid = score, tid
            if best_tid is None:
                tr = Track(self._next, box, now)
                self._tracks[self._next] = tr
                self._next += 1
                best_tid = tr.id
            else:
                tr = self._tracks[best_tid]
                tr.box = box
                tr.last_seen = now
            used.add(best_tid)
            assignments.append((self._tracks[best_tid], box))
        return assignments


# ==========================================================
# THEFT (classical region-change) STATE
# ==========================================================

class TheftGuard:
    """Watches one marked box and fires when its contents change.

    A reference image of the guarded region is captured once it has been stable
    for a few frames. Each tick the current region is compared to the reference;
    a large, sustained difference means the object was moved or removed.
    """

    def __init__(self, sensitivity=0.25, trigger_frames=5):
        self.reference = None
        self.sensitivity = sensitivity
        self.trigger_frames = max(1, int(trigger_frames))
        self._over = 0
        self._stable = 0
        self._last_small = None

    @staticmethod
    def _prep(crop):
        if crop is None or crop.size == 0:
            return None
        g = cv2.cvtColor(crop, cv2.COLOR_BGR2GRAY)
        return cv2.resize(g, (64, 64))

    def score(self, crop):
        """Return (diff_score 0..1, fired: bool)."""
        small = self._prep(crop)
        if small is None:
            return 0.0, False

        if self.reference is None:
            # Wait for a few stable frames before locking the reference, so the
            # baseline is not captured mid-motion.
            if self._last_small is not None:
                d = float(np.mean(np.abs(small.astype("int16")
                                         - self._last_small.astype("int16"))) / 255.0)
                self._stable = self._stable + 1 if d < 0.05 else 0
            self._last_small = small
            if self._stable >= 3:
                self.reference = small
                log.info("Theft guard reference captured")
            return 0.0, False

        diff = float(np.mean(np.abs(small.astype("int16")
                                    - self.reference.astype("int16"))) / 255.0)
        if diff >= self.sensitivity:
            self._over += 1
        else:
            self._over = 0
        fired = self._over >= self.trigger_frames
        if fired:
            self._over = 0  # arm again for the next distinct change
        return diff, fired


# ==========================================================
# PLATE COLOR  (classical, no neural model)
# ----------------------------------------------------------
# Reuses the COCO vehicle boxes: for each vehicle crop it tries to localise the
# license plate (a bright, roughly 2:1-5:1 rectangle) and classifies the plate
# background colour in HSV. Heuristic by design -- cheap, no extra weights,
# tunable, and honest about its limits (dirty/angled plates can be missed).
# ==========================================================

class PlateColorDetector:
    """Localise a license plate in a vehicle crop and classify its colour.

    One instance per (camera, plate_color feature). It only needs a vehicle
    crop, so it is called from the plate_color feature branch for each COCO
    vehicle box. Returns {box, color_code, color_name, conf} or None.
    """

    def __init__(self, min_area=400, min_ratio=1.8, max_ratio=5.5):
        self.min_area = min_area
        self.min_ratio = min_ratio
        self.max_ratio = max_ratio

    def detect(self, frame, vehicle_box):
        """Localise the plate in one vehicle box and classify its colour."""
        x1, y1, x2, y2 = [int(v) for v in vehicle_box]
        crop = frame[max(0, y1):y2, max(0, x1):x2]
        if crop is None or crop.size == 0:
            return None
        plate_box = self._find_plate(crop)
        if plate_box is None:
            return None
        px1, py1, px2, py2 = plate_box
        plate_crop = crop[py1:py2, px1:px2]
        if plate_crop is None or plate_crop.size == 0:
            return None
        try:
            hsv = cv2.cvtColor(plate_crop, cv2.COLOR_BGR2HSV)
        except cv2.error:
            return None
        color = self._classify(hsv)
        if color is None:
            return None
        code, name = color
        # Map the plate-local box back to full-frame coordinates.
        abs_box = (x1 + px1, y1 + py1, x1 + px2, y1 + py2)
        return {"box": abs_box, "color_code": code, "color_name": name, "conf": 0.6}

    def _find_plate(self, crop):
        """Heuristic plate localisation. Returns (x1,y1,x2,y2) in crop coords."""
        h, w = crop.shape[:2]
        if w < 20 or h < 10:
            return None
        try:
            v = cv2.cvtColor(crop, cv2.COLOR_BGR2HSV)[:, :, 2]
        except cv2.error:
            return None
        # Plates are bright; threshold above a high percentile so only the
        # brightest plate-like region survives.
        thresh = max(140, int(np.percentile(v, 78)))
        _, mask = cv2.threshold(v, thresh, 255, cv2.THRESH_BINARY)
        mask = cv2.morphologyEx(mask, cv2.MORPH_OPEN, np.ones((3, 3), np.uint8))
        contours, _ = cv2.findContours(mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
        best = None
        for c in contours:
            area = cv2.contourArea(c)
            if area < self.min_area:
                continue
            x, y, cw, ch = cv2.boundingRect(c)
            ratio = cw / float(ch) if ch else 0
            if ratio < self.min_ratio or ratio > self.max_ratio:
                continue
            # Prefer a plate-like aspect ratio (close to 3:1) and larger area.
            score = area / (1.0 + abs(ratio - 3.0))
            if best is None or score > best[0]:
                best = (score, (x, y, x + cw, y + ch))
        return best[1] if best is not None else None

    @staticmethod
    def _classify(hsv_roi):
        """Return (color_code, color_name) from the mean HSV of a plate crop."""
        if hsv_roi is None or hsv_roi.size == 0:
            return None
        h = float(np.mean(hsv_roi[:, :, 0]))
        s = float(np.mean(hsv_roi[:, :, 1]))
        v = float(np.mean(hsv_roi[:, :, 2]))
        # White: low saturation, high value.
        if s <= 60 and v >= 140:
            return ("white", "White")
        # Yellow: hue 20-35 with moderate+ saturation.
        if 20 <= h <= 35 and s >= 60 and v >= 140:
            return ("yellow", "Yellow")
        # Green: hue 45-85.
        if 45 <= h <= 85 and s >= 50:
            return ("green", "Green")
        # Red: hue wraps around 0/180.
        if (h <= 12 or h >= 165) and s >= 80:
            return ("red", "Red")
        return None


# ==========================================================
# CAMERA TAMPERING  (always-on, classical, no neural model)
# ----------------------------------------------------------
# One instance per camera. It keeps a slowly-adapting grayscale baseline of the
# camera's normal view plus a baseline sharpness, and each check compares the
# current frame to decide blocked / defocused / scene-change. A condition must
# persist for TAMPER_SUSTAIN_SECONDS before it is reported, which is what keeps
# a hand briefly waved near the lens, or a passing truck, from tripping it.
# ==========================================================

class TamperDetector:
    """Detects blocked / defocused / moved cameras from the raw frame alone."""

    __slots__ = ("baseline", "baseline_sharp", "_since", "_last_check", "_warmup")

    def __init__(self):
        self.baseline = None          # adapting grayscale reference (float32)
        self.baseline_sharp = None    # adapting normal sharpness value
        self._since = {}              # reason -> monotonic time it began
        self._last_check = 0.0
        self._warmup = 0              # frames seen before baseline is trusted

    @staticmethod
    def _sharpness(gray):
        """Variance of the Laplacian: high = sharp, low = blurry."""
        return float(cv2.Laplacian(gray, cv2.CV_64F).var())

    def check(self, frame, now):
        """Analyse one frame. Returns (reason, detail) if tampered, else None.

        Rate-limited internally to TAMPER_ANALYZE_INTERVAL, so calling it every
        tick is cheap. `reason` is one of 'blocked' | 'defocused' | 'scene'.
        """
        if now - self._last_check < TAMPER_ANALYZE_INTERVAL:
            return None
        self._last_check = now
        if frame is None or frame.size == 0:
            return None

        small = cv2.resize(frame, (320, 180))
        gray = cv2.cvtColor(small, cv2.COLOR_BGR2GRAY)
        mean = float(gray.mean())
        std = float(gray.std())
        sharp = self._sharpness(gray)

        # Build the baseline over the first few checks (camera assumed normal
        # at startup).
        if self.baseline is None:
            self.baseline = gray.astype("float32")
            self.baseline_sharp = sharp
            self._warmup = 1
            return None
        if self._warmup < 5:
            self._warmup += 1
            self._adapt(gray, sharp)
            return None

        # --- Evaluate the three conditions on this frame ---
        reason, detail = None, {}

        # Blocked: very dark OR almost no texture (covered/painted lens).
        if mean <= TAMPER_DARK_MEAN or std <= TAMPER_UNIFORM_STD:
            reason = "blocked"
            detail = {"mean": round(mean, 1), "std": round(std, 1)}

        # Defocused: sharpness collapsed well below the camera's normal.
        elif self.baseline_sharp and sharp < TAMPER_BLUR_RATIO * self.baseline_sharp:
            reason = "defocused"
            detail = {"sharpness": round(sharp, 1),
                      "baseline": round(self.baseline_sharp, 1)}

        # Scene change / moved: the whole view differs sharply from baseline.
        else:
            diff = float(np.mean(np.abs(gray.astype("float32") - self.baseline)) / 255.0)
            if diff >= TAMPER_SCENE_DIFF:
                reason = "scene"
                detail = {"scene_diff": round(diff, 3)}

        if reason is None:
            # Normal frame: clear any pending timers and let the baseline track
            # slow lighting changes (day/night) so it never drifts into a false
            # alarm.
            self._since.clear()
            self._adapt(gray, sharp)
            return None

        # A condition is present. Only report it once it has been sustained,
        # and do NOT adapt the baseline while abnormal (so tampering is never
        # absorbed as the new normal).
        started = self._since.get(reason)
        if started is None:
            self._since[reason] = now
            return None
        if now - started >= TAMPER_SUSTAIN_SECONDS:
            return reason, detail
        return None

    def _adapt(self, gray, sharp):
        """Exponentially blend the current normal frame into the baseline."""
        a = 0.02  # slow adaptation; robust to brief motion, tracks lighting
        self.baseline = (1 - a) * self.baseline + a * gray.astype("float32")
        if self.baseline_sharp is None:
            self.baseline_sharp = sharp
        else:
            self.baseline_sharp = (1 - a) * self.baseline_sharp + a * sharp


# ==========================================================
# VEHICLE COLLISION  (motion heuristic, fused with accident.pt)
# ----------------------------------------------------------
# The behavioural half of the hybrid collision detector. It tracks vehicles by
# IoU, keeps a short motion history per vehicle, and scores a collision when a
# pair of vehicles that were approaching each other come into contact (boxes
# overlap) AND at least one shows an abrupt velocity change at that moment - the
# "impact jerk". The worker fuses this score (OR/max) with the trained
# accident.pt visual score, so a crash the model misses can still be caught by
# motion and vice versa.
# ==========================================================

class _VehTrack:
    __slots__ = ("id", "box", "last_seen", "centres")

    def __init__(self, tid, box, now):
        self.id = tid
        self.box = box
        self.last_seen = now
        self.centres = []   # recent (t, cx, cy, size) for velocity/jerk


class CollisionDetector:
    """Motion-based vehicle-collision scorer. One instance per camera+feature."""

    def __init__(self, overlap_iou=COLLISION_OVERLAP_IOU, jerk=COLLISION_JERK):
        self.overlap_iou = overlap_iou
        self.jerk = jerk
        self._tracks = {}
        self._next = 1

    @staticmethod
    def _centre(box):
        x1, y1, x2, y2 = box
        return (x1 + x2) / 2.0, (y1 + y2) / 2.0, max(1.0, max(x2 - x1, y2 - y1))

    def _match(self, boxes, now):
        """IoU-match vehicle boxes to tracks; returns [(track, box)]."""
        for tid in [t for t, tr in self._tracks.items()
                    if now - tr.last_seen > TRACK_TTL_SECONDS]:
            del self._tracks[tid]
        out, used = [], set()
        for box in boxes:
            best, best_iou = None, 0.2
            for tid, tr in self._tracks.items():
                if tid in used:
                    continue
                s = iou(box, tr.box)
                if s >= best_iou:
                    best_iou, best = s, tid
            if best is None:
                tr = _VehTrack(self._next, box, now)
                self._tracks[self._next] = tr
                self._next += 1
                best = tr.id
            else:
                tr = self._tracks[best]
                tr.box = box
                tr.last_seen = now
            used.add(best)
            out.append((self._tracks[best], box))
        return out

    def _speed(self, tr):
        """Latest speed in size-normalised units/sec, or None."""
        c = tr.centres
        if len(c) < 2:
            return None
        (t0, x0, y0, s0), (t1, x1, y1, s1) = c[-2], c[-1]
        dt = t1 - t0
        if dt <= 1e-3:
            return None
        return ((x1 - x0) ** 2 + (y1 - y0) ** 2) ** 0.5 / s1 / dt

    def update(self, vehicles, now):
        """Advance tracks and return the best collision candidate.

        `vehicles` is a list of {box, conf} (already ROI/conf filtered).
        Returns {box, score, ids} for the strongest collision this tick, or
        None. `score` is a 0..1 behavioural confidence.
        """
        assigned = self._match([v["box"] for v in vehicles], now)
        # Record motion history + remember each track's speed before this frame.
        prev_speed = {}
        for tr, box in assigned:
            prev_speed[tr.id] = self._speed(tr)
            cx, cy, size = self._centre(box)
            tr.centres.append((now, cx, cy, size))
            if len(tr.centres) > 12:
                tr.centres = tr.centres[-12:]

        best = None
        for i in range(len(assigned)):
            for j in range(i + 1, len(assigned)):
                ta, ba = assigned[i]
                tb, bb = assigned[j]
                # 1. Contact: the two vehicle boxes overlap.
                ov = iou(ba, bb)
                if ov < self.overlap_iou:
                    continue
                # 2. Impact jerk: at least one vehicle's speed changed abruptly
                #    between the previous frame and now (sudden stop or shove).
                jerk = 0.0
                for t in (ta, tb):
                    sp_now = self._speed(t)
                    sp_prev = prev_speed.get(t.id)
                    if sp_now is not None and sp_prev is not None:
                        jerk = max(jerk, abs(sp_now - sp_prev))
                if jerk < self.jerk:
                    continue
                # Score blends how hard the overlap and the jerk were.
                score = min(0.99, 0.5 + ov + (jerk - self.jerk) / 4.0)
                x1 = min(ba[0], bb[0]); y1 = min(ba[1], bb[1])
                x2 = max(ba[2], bb[2]); y2 = max(ba[3], bb[3])
                cand = {"box": (x1, y1, x2, y2), "score": score,
                        "ids": tuple(sorted((ta.id, tb.id)))}
                if best is None or score > best["score"]:
                    best = cand
        return best


# ==========================================================
# FIRE/SMOKE PRE-FILTER  (classical, no neural model)
# ----------------------------------------------------------
# A cheap classical gate that runs BEFORE the fire model on every frame. It
# checks for fire (HSV colour + temporal flicker) and smoke (gray diffuse motion)
# signatures. Only frames it flags as suspicious are sent to the neural fire
# model, so the model (and its VRAM) is skipped on the majority of clean frames.
#
# Tuned for HIGH RECALL: a false positive (gate says "suspicious" when there is
# no fire) just means the model runs unnecessarily -- the current behaviour. A
# false negative (gate says "clean" when there IS fire) is the bad case, so the
# thresholds are conservative and a forced check every FORCE_INTERVAL seconds
# is a safety net.
# ==========================================================

class FireSmokePreFilter:
    """Classical fire/smoke pre-filter gate (no neural model).

    One instance per camera. check() returns True if the frame MIGHT contain
    fire or smoke and should be sent to the neural model; False to skip it.
    """

    __slots__ = ("fire_area_min", "smoke_area_min", "flicker_min",
                 "_prev_fire_mask", "_prev_gray", "_last_forced")

    def __init__(self, fire_area_min=None, smoke_area_min=None, flicker_min=None):
        self.fire_area_min = fire_area_min or FIRE_PREFILTER_FIRE_AREA
        self.smoke_area_min = smoke_area_min or FIRE_PREFILTER_SMOKE_AREA
        self.flicker_min = flicker_min or FIRE_PREFILTER_FLICKER
        self._prev_fire_mask = None
        self._prev_gray = None
        self._last_forced = 0.0

    def check(self, frame, now):
        """Return True if the frame might contain fire or smoke (run the model).

        A True result means 'run the neural fire model on this frame'. A False
        result means 'skip it -- the classical checks see nothing suspicious'.

        Tuned for MAXIMUM RECALL (never miss a fire): the fire colour mask is
        very broad (low S/V thresholds, wide hue range) so even dim, distant,
        smoke-obscured, or JPEG-compressed fire triggers the gate. False
        positives (orange safety vests, traffic signs) are acceptable -- the
        neural model rejects them, and the cost is just one extra inference.

        A forced check every FIRE_PREFILTER_FORCE_INTERVAL seconds is a safety
        net so a fire the colour gate misses is never missed for more than that
        interval.
        """
        # Safety net: periodically force a check regardless of what the
        # classical checks see.
        if now - self._last_forced >= FIRE_PREFILTER_FORCE_INTERVAL:
            self._last_forced = now
            return True

        if frame is None or frame.size == 0:
            return True  # be safe; let the model handle it

        # Downscale for speed (~0.05 ms per check on an RTX 4500).
        small = cv2.resize(frame, (320, 180))
        try:
            hsv = cv2.cvtColor(small, cv2.COLOR_BGR2HSV)
        except cv2.error:
            return True  # be safe

        h, s, v = hsv[:, :, 0], hsv[:, :, 1], hsv[:, :, 2]
        kernel = np.ones((3, 3), np.uint8)

        # ---- Fire: very broad HSV colour mask (maximize recall) ----
        # Covers red through yellow (H 0-40, plus H 165-180 which wraps around)
        # with LOW saturation/brightness thresholds to catch:
        #   - dim or distant fire (low V)
        #   - smoke-obscured fire (low S)
        #   - JPEG-compressed fire (reduced S/V)
        # Also catches white-hot fire core (very hot fire is nearly white:
        # high V, very low S in the red-yellow hue range).
        fire_color = (
            (((h <= 40) | (h >= 165)) & (s >= FIRE_PREFILTER_FIRE_S) &
             (v >= FIRE_PREFILTER_FIRE_V))                       # fire colour
            |
            ((h <= 40) & (s <= 40) & (v >= 200))                 # white-hot core
        )
        fire_mask = np.uint8(fire_color) * 255
        fire_mask = cv2.morphologyEx(fire_mask, cv2.MORPH_OPEN, kernel)
        fire_ratio = float(np.count_nonzero(fire_mask)) / float(fire_mask.size)

        # Temporal flicker: fire regions change between frames. In production
        # this helps reject static orange objects (vests don't flicker, fire
        # does). We update _prev_fire_mask regardless.
        flicker = 0.0
        if self._prev_fire_mask is not None and \
                self._prev_fire_mask.shape == fire_mask.shape:
            flicker = float(np.count_nonzero(
                cv2.bitwise_xor(fire_mask, self._prev_fire_mask)
            )) / float(fire_mask.size)
        self._prev_fire_mask = fire_mask

        # Pass if ANY fire-coloured region is present (even tiny) -- this is
        # the primary gate, tuned for maximum recall. The flicker check is a
        # BONUS that catches fires where the colour is borderline but the
        # temporal change confirms something is happening. We never REQUIRE
        # flicker because that would risk missing steady/large fires.
        if fire_ratio >= self.fire_area_min or \
                (fire_ratio > 0 and flicker >= self.flicker_min):
            return True

        # ---- Smoke: gray diffuse regions with temporal motion ----
        # Smoke is gray (low saturation), not too dark and not pure white, and
        # it moves/expands. Noisier than the fire check (gray is common), so
        # the area threshold is higher and motion is required.
        gray_mask = (s <= 60) & (v >= 60) & (v <= 200)
        gray_mask_u8 = np.uint8(gray_mask) * 255
        gray_mask_u8 = cv2.morphologyEx(gray_mask_u8, cv2.MORPH_OPEN, kernel)

        gray_ratio = float(np.count_nonzero(gray_mask_u8)) / float(gray_mask_u8.size)

        # Temporal motion within gray regions.
        gray = hsv[:, :, 2]  # value channel (grayscale proxy)
        smoke_motion = 0.0
        if self._prev_gray is not None and self._prev_gray.shape == gray.shape:
            diff = cv2.absdiff(gray, self._prev_gray)
            masked_diff = cv2.bitwise_and(diff, diff, mask=gray_mask_u8)
            gray_pixels = np.count_nonzero(gray_mask_u8)
            if gray_pixels > 0:
                smoke_motion = float(np.sum(masked_diff)) / (255.0 * gray_pixels)
        self._prev_gray = gray

        return gray_ratio >= self.smoke_area_min and \
            smoke_motion >= FIRE_PREFILTER_SMOKE_MOTION


# ==========================================================
# ACTION RECOGNITION  (pose-keypoint, sliding window)
# ----------------------------------------------------------
# Path 1 from the design: per-person skeletons from a YOLO pose model feed a
# sliding-window classifier that labels fighting / falling / running. This fits
# the existing per-frame, batched-YOLO pipeline (so it scales across cameras
# and workers), unlike a 3D video model.
#
# Two interchangeable back-ends, chosen automatically:
#   * TRAINED  - if models/action.pt is present, each person's recent keypoint
#                window is fed to it (swap-in upgrade, no other code change).
#   * HEURISTIC- otherwise a transparent keypoint-motion heuristic is used:
#                  running  = high, sustained horizontal body speed + leg gait
#                  falling  = torso rotating toward horizontal + fast vertical
#                             drop of the head/shoulders, then staying low
#                  fighting = two or more people very close with high-energy,
#                             erratic limb motion (wrists/arms) toward each other
# The heuristic is intentionally conservative (needs the signal sustained across
# several frames) to keep false positives down -- accuracy over noise.
# ==========================================================

# Action labels, shared with the feature branch and the alert metadata.
ACTION_RUNNING = "running"
ACTION_FALLING = "falling"
ACTION_FIGHTING = "fighting"
ACTION_NONE = "normal"


def _kp(keypoints, idx):
    """Return (x, y, vis) for a keypoint index, or None if missing/low-vis."""
    if idx < 0 or idx >= len(keypoints):
        return None
    x, y, v = keypoints[idx]
    if v < 0.3:
        return None
    return (x, y, v)


def _mid(a, b):
    if a is None or b is None:
        return a or b
    return ((a[0] + b[0]) / 2.0, (a[1] + b[1]) / 2.0)


class PersonActionState:
    """Sliding window of one tracked person's pose, with derived action scores.

    Keeps a short history (a few seconds) of torso centre, body height, torso
    tilt and limb positions, all normalised by the person's bounding-box height
    so the measures are scale-invariant (a distant person and a near one give
    comparable numbers). The classifier reads this history.
    """

    __slots__ = ("history", "last_seen", "box", "keypoints",
                 "action", "action_conf", "last_centre")

    def __init__(self):
        self.history = []          # list of dicts: {t, cx, cy, h, tilt, wrists}
        self.last_seen = 0.0
        self.box = None
        self.keypoints = []
        self.action = ACTION_NONE
        self.action_conf = 0.0
        self.last_centre = None

    def update(self, box, keypoints, now, window_seconds):
        self.box = box
        self.keypoints = keypoints
        self.last_seen = now
        x1, y1, x2, y2 = box
        h = max(1.0, y2 - y1)

        l_sh, r_sh = _kp(keypoints, KP_L_SHOULDER), _kp(keypoints, KP_R_SHOULDER)
        l_hip, r_hip = _kp(keypoints, KP_L_HIP), _kp(keypoints, KP_R_HIP)
        sh = _mid(l_sh, r_sh)
        hip = _mid(l_hip, r_hip)

        # Torso tilt: angle of the shoulder->hip line from vertical (0 = upright,
        # ~90 = lying/horizontal). This is the main "falling" signal.
        tilt = 0.0
        if sh is not None and hip is not None:
            dx = hip[0] - sh[0]
            dy = hip[1] - sh[1]
            tilt = abs(math.degrees(math.atan2(abs(dx), abs(dy) + 1e-6)))

        centre = _mid(sh, hip) or ((x1 + x2) / 2.0, (y1 + y2) / 2.0)
        wrists = [_kp(keypoints, 9), _kp(keypoints, 10)]  # L/R wrist

        self.history.append({
            "t": now, "cx": centre[0], "cy": centre[1], "h": h,
            "tilt": tilt, "wrists": wrists, "box": box,
        })
        # Trim to the window.
        cutoff = now - max(0.5, window_seconds)
        self.history = [s for s in self.history if s["t"] >= cutoff]
        self.last_centre = centre


class ActionClassifier:
    """Classifies per-person actions from a sliding window of pose keypoints.

    One instance per (camera, feature). It tracks people by IoU, keeps each
    one's PersonActionState window, and every tick returns a list of
    (track_id, box, action_label, confidence) for people whose action is
    abnormal (running / falling / fighting).
    """

    def __init__(self, models, window_seconds=1.5, action_threshold=0.5):
        self.models = models
        self.window_seconds = window_seconds
        self.action_threshold = action_threshold
        self.tracker = Tracker(iou_threshold=0.3)
        self.states = {}    # track_id -> PersonActionState

    def update(self, persons, now):
        """Advance all person states and return abnormal-action results.

        `persons` is the pose model's per-frame output for this camera:
        [{box, conf, keypoints}, ...]. Returns [{track_id, box, action, conf,
        keypoints}] for people currently doing something abnormal.
        """
        boxes = [p["box"] for p in persons]
        assigned = self.tracker.update(boxes, now)

        # Map each assigned track back to its person payload (same order as
        # boxes were passed in).
        results = []
        active_ids = set()
        for (track, box), person in zip(assigned, persons):
            active_ids.add(track.id)
            st = self.states.get(track.id)
            if st is None:
                st = PersonActionState()
                self.states[track.id] = st
            st.update(box, person.get("keypoints", []), now, self.window_seconds)

        # Forget states for tracks that have expired.
        for tid in list(self.states):
            if now - self.states[tid].last_seen > TRACK_TTL_SECONDS:
                del self.states[tid]

        # Classify. Fighting is pairwise, so it needs all states together.
        fighting_ids = self._detect_fighting(active_ids, now)

        for tid in active_ids:
            st = self.states.get(tid)
            if st is None:
                continue
            action, conf = self._classify_person(st, now)
            # Fighting (interaction) overrides a solo label when present.
            if tid in fighting_ids:
                action, conf = ACTION_FIGHTING, max(conf, fighting_ids[tid])
            st.action, st.action_conf = action, conf
            if action != ACTION_NONE and conf >= self.action_threshold:
                results.append({
                    "track_id": tid, "box": st.box, "action": action,
                    "conf": conf, "keypoints": st.keypoints,
                })
        return results

    # ---- single-person actions: running, falling -------------------------
    def _classify_person(self, st, now):
        hist = st.history
        if len(hist) < 3:
            return ACTION_NONE, 0.0

        dt = hist[-1]["t"] - hist[0]["t"]
        if dt <= 1e-3:
            return ACTION_NONE, 0.0

        # Normalise motion by body height so it is scale invariant, and express
        # speed in "body-heights per second".
        h = max(1.0, sum(s["h"] for s in hist) / len(hist))
        dx = hist[-1]["cx"] - hist[0]["cx"]
        dy = hist[-1]["cy"] - hist[0]["cy"]
        horiz_speed = abs(dx) / h / dt      # body-heights/sec sideways
        vert_speed = dy / h / dt            # +ve = moving down the frame

        tilt_now = hist[-1]["tilt"]
        tilt_start = hist[0]["tilt"]

        # --- Falling: torso goes toward horizontal AND the body drops fast,
        #     then stays low. Require both the tilt swing and the vertical drop
        #     so a person merely bending over is not a fall.
        tilt_swing = tilt_now - tilt_start
        if tilt_now >= 55 and tilt_swing >= 25 and vert_speed >= 0.6:
            conf = min(0.99, 0.5 + tilt_now / 180.0 + min(vert_speed, 1.5) / 3.0)
            return ACTION_FALLING, conf

        # --- Running: sustained high horizontal speed while roughly upright.
        if horiz_speed >= 1.2 and tilt_now < 45:
            # Scale confidence with speed; cap so it is never a false "certain".
            conf = min(0.95, 0.45 + (horiz_speed - 1.2) / 2.0)
            return ACTION_RUNNING, conf

        return ACTION_NONE, 0.0

    # ---- interaction action: fighting ------------------------------------
    def _detect_fighting(self, active_ids, now):
        """Return {track_id: confidence} for people in a fighting interaction.

        Fighting signature: two people whose bodies are close (centres within
        ~1.2 body-heights), both showing high, erratic limb energy (fast wrist
        motion), sustained over the window.
        """
        out = {}
        ids = [i for i in active_ids if i in self.states]
        for a_i in range(len(ids)):
            for b_i in range(a_i + 1, len(ids)):
                ta, tb = ids[a_i], ids[b_i]
                sa, sb = self.states[ta], self.states[tb]
                if len(sa.history) < 3 or len(sb.history) < 3:
                    continue
                ha = max(1.0, sa.history[-1]["h"])
                ca = (sa.history[-1]["cx"], sa.history[-1]["cy"])
                cb = (sb.history[-1]["cx"], sb.history[-1]["cy"])
                dist = ((ca[0] - cb[0]) ** 2 + (ca[1] - cb[1]) ** 2) ** 0.5
                if dist > 1.2 * ha:
                    continue  # not close enough to be interacting
                ea = self._limb_energy(sa)
                eb = self._limb_energy(sb)
                # Both need meaningful motion; fighting is mutual.
                if ea < 0.8 or eb < 0.8:
                    continue
                conf = min(0.97, 0.5 + (min(ea, eb) - 0.8) / 2.0)
                out[ta] = max(out.get(ta, 0.0), conf)
                out[tb] = max(out.get(tb, 0.0), conf)
        return out

    @staticmethod
    def _limb_energy(st):
        """Mean wrist speed over the window, in body-heights/sec.

        High, erratic wrist motion is the clearest cheap proxy for striking.
        """
        hist = st.history
        if len(hist) < 2:
            return 0.0
        total, n = 0.0, 0
        for prev, cur in zip(hist[:-1], hist[1:]):
            dt = cur["t"] - prev["t"]
            if dt <= 1e-3:
                continue
            h = max(1.0, cur["h"])
            for w_prev, w_cur in zip(prev["wrists"], cur["wrists"]):
                if w_prev is None or w_cur is None:
                    continue
                d = ((w_cur[0] - w_prev[0]) ** 2 + (w_cur[1] - w_prev[1]) ** 2) ** 0.5
                total += d / h / dt
                n += 1
        return total / n if n else 0.0


# ==========================================================
# RTSP CAPTURE  (one latest-frame thread per camera)
# ==========================================================

class CameraStream:
    """Background RTSP reader that always exposes the most recent frame only."""

    def __init__(self, camera_id, rtsp_url, name=""):
        self.camera_id = camera_id
        self.rtsp_url = rtsp_url
        self.name = name or str(camera_id)
        # A test clip is a local video file, not a network URL. It is read and
        # looped at its own frame rate so it behaves like a live camera instead
        # of racing to the end in a fraction of a second.
        self.is_file = not re.match(r"^[a-zA-Z]+://", (rtsp_url or "").strip())
        self._frame = None
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()

    def read(self):
        with self._lock:
            return None if self._frame is None else self._frame.copy()

    def _open(self):
        if self.is_file:
            # Local video file (test clip): plain file open, keep the decode
            # buffer so frames are read in order.
            return cv2.VideoCapture(self.rtsp_url, cv2.CAP_FFMPEG)
        # FFMPEG backend + TCP transport is far more reliable for RTSP.
        os.environ.setdefault("OPENCV_FFMPEG_CAPTURE_OPTIONS", "rtsp_transport;tcp")
        cap = cv2.VideoCapture(self.rtsp_url, cv2.CAP_FFMPEG)
        try:
            cap.set(cv2.CAP_PROP_BUFFERSIZE, 1)
        except Exception:
            pass
        return cap

    def _run(self):
        if self.is_file:
            self._run_file()
            return
        backoff = 1.0
        cap = self._open()
        while not self._stop.is_set():
            if cap is None or not cap.isOpened():
                time.sleep(backoff)
                backoff = min(backoff * 2, 15.0)
                log.warning("Camera %s: reconnecting to RTSP", self.name)
                cap = self._open()
                continue
            ok, frame = cap.read()
            if not ok or frame is None:
                cap.release()
                cap = None
                continue
            backoff = 1.0
            with self._lock:
                self._frame = frame
        if cap is not None:
            cap.release()

    def _run_file(self):
        """Play a local test clip at its native frame rate, looping forever.

        Reading a file with cv2.VideoCapture returns frames as fast as the CPU
        can decode, so without pacing a 30-second clip would be over in a blink.
        We sleep to the clip's own FPS so the "camera" streams in real time, and
        on end-of-file we seek back to frame 0 so it repeats indefinitely.
        """
        cap = self._open()
        while not self._stop.is_set():
            if cap is None or not cap.isOpened():
                time.sleep(1.0)
                log.warning("Test clip %s: reopening %s", self.name, self.rtsp_url)
                cap = self._open()
                continue
            fps = cap.get(cv2.CAP_PROP_FPS) or 0.0
            frame_period = 1.0 / fps if fps and fps > 0 else 1.0 / 25.0
            ok, frame = cap.read()
            if not ok or frame is None:
                # Reached the end -> rewind to the start and keep looping.
                cap.set(cv2.CAP_PROP_POS_FRAMES, 0)
                ok, frame = cap.read()
                if not ok or frame is None:
                    cap.release()
                    cap = None
                    continue
            with self._lock:
                self._frame = frame
            time.sleep(frame_period)
        if cap is not None:
            cap.release()


# ==========================================================
# THE WORKER
# ==========================================================

class DetectionWorker:
    def __init__(self):
        if not API_KEY:
            log.error("INGEST_API_KEY is not set in .env - cannot authenticate.")
            sys.exit(1)
        os.makedirs(SNAPSHOT_DIR, exist_ok=True)
        os.makedirs(LIVE_FRAME_DIR, exist_ok=True)
        self.models = ModelManager()
        self.session = requests.Session()
        self.session.headers.update({"X-API-Key": API_KEY})
        self.streams = {}          # camera_id -> CameraStream
        self.catalog = {}          # feature_code -> {model, alert_type_code, ...}
        self.cameras = {}          # camera_id -> config dict
        self.trackers = defaultdict(Tracker)     # (camera_id, feature) -> Tracker
        self.theft_guards = {}     # (camera_id, feature) -> TheftGuard
        # (camera_id, feature) -> {count, posted_at} for the crowd feature so
        # one alert carries the whole-frame headcount.
        self._group_state = {}
        # (camera_id, feature) -> smart illegal-parking state (known vehicles +
        # the in-progress best-frame capture). See _evaluate_parking().
        self._parking_state = {}
        # (camera_id, feature) -> ActionClassifier for abnormal activity.
        self._action_classifiers = {}
        # (camera_id, feature) -> {action_label: max_people_alerted} so one
        # activity is one alert and a fresh alert fires only when that activity's
        # headcount exceeds its previous max. See _evaluate_activity().
        self._activity_state = {}
        # camera_id -> TamperDetector (always-on, one per camera).
        self._tamper = {}
        # camera_id -> monotonic time of the last tamper POST, so a sustained
        # tamper is not re-POSTed every tick (the server also dedups per day).
        self._tamper_posted = {}
        # (camera_id, feature) -> CollisionDetector (vehicle collision heuristic).
        self._collision = {}
        # (camera_id, feature) -> {vehicle_id_pair: last_posted_monotonic} so the
        # same accident (same two vehicles) is alerted once, not every frame
        # while the wreck sits there. A new pair = a new accident = a new alert.
        self._collision_posted = {}
        # camera_id -> PlateColorDetector (classical plate colour).
        self._plate_detectors = {}
        # camera_id -> FireSmokePreFilter (classical gate before the fire model).
        self._fire_prefilters = {}
        # --- Adaptive FPS scheduling state -----------------------------------
        # camera_id -> monotonic time of last inference tick for that camera.
        self._cam_last_tick = {}
        # camera_id -> monotonic time of last alert posted from that camera.
        self._cam_last_alert = {}
        self._last_config = 0.0

    # ---------- adaptive FPS scheduling --------
    def _cam_target_fps(self, cam_id, now):
        """Return the target FPS for this camera this tick.

        Three tiers:
          ACTIVE  - raised an alert recently → DETECTOR_FPS × ADAPTIVE_ACTIVE_MULT
          NORMAL  - default → DETECTOR_FPS
          IDLE    - no activity for ADAPTIVE_IDLE_AFTER seconds → ADAPTIVE_IDLE_FPS

        Fire cameras are floored at ADAPTIVE_FIRE_MIN_FPS regardless of idle state.
        """
        if not ADAPTIVE_FPS_ENABLED:
            return DETECTOR_FPS

        last_alert = self._cam_last_alert.get(cam_id, 0.0)
        since_alert = now - last_alert

        # Active tier: recent alert
        if last_alert and since_alert <= ADAPTIVE_ACTIVE_WINDOW:
            return DETECTOR_FPS * ADAPTIVE_ACTIVE_MULT

        # Idle tier: no activity for a long time
        if since_alert > ADAPTIVE_IDLE_AFTER:
            # Safety floor for fire cameras
            cam = self.cameras.get(cam_id, {})
            has_fire = any(
                f.get("feature_code") in ("fire", "smoke")
                for f in cam.get("features", [])
            )
            if has_fire:
                return max(ADAPTIVE_IDLE_FPS, ADAPTIVE_FIRE_MIN_FPS)
            return ADAPTIVE_IDLE_FPS

        return DETECTOR_FPS

    def _cam_due(self, cam_id, now):
        """Return True if this camera is due for inference this tick."""
        target_fps = self._cam_target_fps(cam_id, now)
        interval   = 1.0 / max(0.1, target_fps)
        last_tick  = self._cam_last_tick.get(cam_id, 0.0)
        return (now - last_tick) >= interval

    def _mark_alert(self, cam_id, now):
        """Record that this camera just raised an alert (called from _post)."""
        self._cam_last_alert[cam_id] = now

    # ---------- config ----------
    def refresh_config(self):
        try:
            r = self.session.get(f"{API_BASE}/api/detection/config", timeout=15)
            r.raise_for_status()
            data = r.json()
        except Exception as exc:
            log.warning("Could not fetch detection config: %s", exc)
            return
        self.catalog = data.get("catalog", {})
        cameras = {c["camera_id"]: c for c in data.get("cameras", [])}
        self.cameras = cameras

        wanted = set(cameras.keys())
        running = set(self.streams.keys())
        # Stop streams for cameras that are no longer active.
        for cam_id in running - wanted:
            self.streams[cam_id].stop()
            del self.streams[cam_id]
            log.info("Stopped camera %s (no longer active)", cam_id)
        # Start a stream for every active camera. Note we stream ALL active
        # cameras, not only ones with a feature toggled on, because camera
        # tampering is always-on and must be analysed everywhere.
        for cam_id in wanted - running:
            cam = cameras[cam_id]
            if not (cam.get("rtsp_url") or "").strip():
                continue
            self.streams[cam_id] = CameraStream(
                cam_id, cam["rtsp_url"], cam.get("camera_name")).start()
            log.info("Started camera %s (%s): %d feature(s) + tamper",
                     cam_id, cam.get("camera_name"), len(cam.get("features", [])))

    # ---------- one analysis tick ----------
    def tick(self):
        now = time.monotonic()
        # Grab the latest frame from every running camera once per tick.
        frames = {}
        for cam_id, stream in self.streams.items():
            # Adaptive FPS: only process this camera if its interval has elapsed.
            if ADAPTIVE_FPS_ENABLED and not self._cam_due(cam_id, now):
                continue
            f = stream.read()
            if f is not None:
                frames[cam_id] = f
                self._cam_last_tick[cam_id] = now
        if not frames:
            return

        # Decide which models each camera needs this tick, then batch per model.
        # model_key -> list of (camera_id, frame)
        model_batches = defaultdict(list)
        pose_batch = []            # [(camera_id, frame)] for the pose model
        for cam_id in frames:
            # Fire/smoke pre-filter: run once per camera per tick, cache the
            # result so both fire and smoke features share one check.
            fire_suspicious = None  # None = not yet checked this tick
            for feat in self.cameras[cam_id].get("features", []):
                spec = self.catalog.get(feat["feature_code"])
                if not spec:
                    continue
                model = spec.get("model")
                if model in ("coco", "ppe", "fire", "weapon", "accident"):
                    # Fire/smoke pre-filter gate: only send this camera's frame
                    # to the fire model when the classical pre-filter sees a
                    # plausible fire/smoke signature (or a periodic forced
                    # check fires). This skips the neural model on the majority
                    # of clean frames, cutting fire-model VRAM several-fold.
                    if model == "fire" and FIRE_PREFILTER_ENABLED:
                        if fire_suspicious is None:
                            pf = self._fire_prefilters.get(cam_id)
                            if pf is None:
                                pf = FireSmokePreFilter()
                                self._fire_prefilters[cam_id] = pf
                            fire_suspicious = pf.check(frames[cam_id], now)
                        if not fire_suspicious:
                            log.debug("Fire pre-filter: camera %s frame skipped "
                                      "(no fire/smoke colour signature)", cam_id)
                            continue  # skip the fire model for this camera
                    # Only add a camera once per model even if two features
                    # share it.
                    if not any(cid == cam_id for cid, _ in model_batches[model]):
                        model_batches[model].append((cam_id, frames[cam_id]))
                elif model == "pose":
                    if not any(cid == cam_id for cid, _ in pose_batch):
                        pose_batch.append((cam_id, frames[cam_id]))

        # Run each needed detection/classification model as one batched pass.
        results = {}   # (model_key, camera_id) -> detections
        for model_key, batch in model_batches.items():
            if not batch:
                continue
            cam_ids = [cid for cid, _ in batch]
            imgs = [img for _, img in batch]
            # A low floor here; each feature applies its own confidence after.
            per_frame = self.models.infer_batch(model_key, imgs, conf=0.25)
            for cid, dets in zip(cam_ids, per_frame):
                results[(model_key, cid)] = dets

        # Pose runs as its own batched pass (different output shape). Stored
        # under ("pose", cam_id) so the activity feature reads it like the rest.
        if pose_batch:
            cam_ids = [cid for cid, _ in pose_batch]
            imgs = [img for _, img in pose_batch]
            per_frame = self.models.infer_pose(imgs, conf=0.25)
            for cid, persons in zip(cam_ids, per_frame):
                results[("pose", cid)] = persons

        # Now evaluate each feature per camera using the shared results.
        # Overlays and ROI outlines are accumulated per camera so the live
        # annotated frame shows everything currently detected, not just alerts.
        for cam_id, frame in frames.items():
            h, w = frame.shape[:2]
            cam = self.cameras[cam_id]
            overlays = []   # {box, label, color}
            rois = []       # (pixel_polygon, color)
            for feat in cam.get("features", []):
                code = feat["feature_code"]
                spec = self.catalog.get(code)
                if not spec:
                    continue
                try:
                    self._eval_feature(cam_id, code, spec, feat, frame, w, h,
                                       results, now, overlays, rois)
                except Exception:
                    log.exception("Feature %s failed on camera %s", code, cam_id)

            # Camera tampering is ALWAYS on -- run it on every active camera,
            # independent of which (if any) features are toggled on. It draws
            # its own banner overlay when tripped so the live feed shows it.
            if cam.get("tamper_enabled", True):
                try:
                    self._evaluate_tamper(cam_id, cam, frame, now, overlays)
                except Exception:
                    log.exception("Tamper check failed on camera %s", cam_id)

            # Publish the live annotated frame for the web tier to stream.
            try:
                self._write_live_frame(cam_id, cam.get("camera_name", str(cam_id)),
                                       frame, overlays, rois)
            except Exception:
                log.exception("Failed to write live frame for camera %s", cam_id)

    # ---------- per-feature logic ----------
    def _conf_floor(self, feat, spec):
        if feat.get("min_confidence") is not None:
            return float(feat["min_confidence"])
        params = {**(spec.get("default_params") or {}), **(feat.get("params") or {})}
        return float(params.get("min_confidence", DEFAULT_CONF))

    def _param(self, feat, spec, key, default):
        params = {**(spec.get("default_params") or {}), **(feat.get("params") or {})}
        return params.get(key, default)

    def _eval_feature(self, cam_id, code, spec, feat, frame, w, h, results, now,
                      overlays, rois):
        model = spec.get("model")
        poly = roi_to_pixels(feat.get("roi_polygon"), w, h)
        conf_floor = self._conf_floor(feat, spec)
        alert_code = spec.get("alert_type_code")
        color = FEATURE_COLORS.get(code, (0, 0, 255))
        if poly:
            rois.append((poly, color))

        def add_overlays(dets, label_fn):
            for d in dets:
                overlays.append({"box": d["box"], "color": color,
                                 "label": label_fn(d)})

        if code == "restricted_area":
            # A restricted area must flag ANY intruder, not only people: a
            # vehicle entering the zone is just as much a breach. So we keep
            # both persons and vehicles (COCO car/motorcycle/bus/truck) and let
            # the label follow the object type.
            dets = [d for d in results.get(("coco", cam_id), [])
                    if (d["cls"] == COCO_PERSON or d["cls"] in COCO_VEHICLES)
                    and d["conf"] >= conf_floor
                    and det_in_roi(d["box"], poly, "bottom")]

            def _restricted_label(d):
                return ("Vehicle in restricted area"
                        if d["cls"] in COCO_VEHICLES
                        else "Person in restricted area")

            add_overlays(
                dets,
                lambda d: f"{'Vehicle' if d['cls'] in COCO_VEHICLES else 'Person'} "
                          f"{d['conf']:.2f}",
            )
            # ONE alert for everyone in the zone at once (all intruders boxed on
            # a single snapshot), not one alert per person.
            self._track_and_post_group(cam_id, code, dets, frame, alert_code, now,
                                       label=_restricted_label, singular="intruder")

        elif code == "crowd":
            # Count EVERY person inside the ROI (not just the tightest cluster),
            # box them all, and raise one alert carrying the total headcount.
            people = [d for d in results.get(("coco", cam_id), [])
                      if d["cls"] == COCO_PERSON and d["conf"] >= conf_floor
                      and det_in_roi(d["box"], poly, "bottom")]
            threshold = int(self._param(feat, spec, "people_threshold", 4))
            # Box everyone so the live feed always shows who is being counted.
            add_overlays(people, lambda d: "Person")
            # A crowd is only an alert once the headcount exceeds the threshold.
            self._post_group_count(cam_id, code, people, frame, alert_code, now,
                                   label="person", min_count=threshold + 1)

        elif code == "illegal_parking":
            # Every vehicle inside the ROI is boxed on the live feed. The set is
            # wider than the default vehicle group so two-wheelers count too:
            # cars, motorcycles, buses, trucks AND bicycles. Two-wheelers get a
            # gentler confidence floor (they score lower than cars), capped so it
            # is never stricter than the feature's own floor. Alerting is smart:
            # a vehicle that just stays parked is alerted once, and only a NEW
            # vehicle raises a fresh alert -- with the sharpest captured frame.
            two_wheeler_floor = min(conf_floor, PARK_TWO_WHEELER_CONF)

            def _park_floor(cls):
                return two_wheeler_floor if cls in COCO_TWO_WHEELERS else conf_floor

            vehicles = [d for d in results.get(("coco", cam_id), [])
                        if d["cls"] in PARKING_VEHICLES
                        and d["conf"] >= _park_floor(d["cls"])
                        and det_in_roi(d["box"], poly, "bottom")]
            add_overlays(vehicles, lambda d: d.get("name", "vehicle"))
            self._evaluate_parking(cam_id, code, vehicles, frame, alert_code, now)

        elif code == "no_ppe":
            dets = [d for d in results.get(("ppe", cam_id), [])
                    if d["conf"] >= conf_floor and self._is_ppe_violation(d["name"])
                    and det_in_roi(d["box"], poly, "bottom")]
            add_overlays(dets, lambda d: f"{d.get('name', 'PPE')} {d['conf']:.2f}")
            # ONE alert for everyone missing PPE at once, not one alert per person.
            self._track_and_post_group(
                cam_id, code, dets, frame, alert_code, now,
                label=lambda d: f"{d.get('name', 'PPE')} {d['conf']:.2f}",
                singular="PPE violation")

        elif code in ("fire", "smoke"):
            # Fire and smoke share the one fire model but are DISTINCT features
            # with distinct alerts. The model's class name decides where each
            # detection goes: fire/flame classes feed the fire feature, smoke
            # classes feed the smoke feature. A model whose class carries both
            # words legitimately raises both. Each feature tracks and dedups on
            # its own code, so a fire alert and a smoke alert are independent.
            want = code  # "fire" or "smoke"
            matches = (self._is_smoke if want == "smoke" else self._is_fire)
            label = "Smoke" if want == "smoke" else "Fire"
            dets = [d for d in results.get(("fire", cam_id), [])
                    if d["conf"] >= conf_floor and matches(d["name"])
                    and (d.get("whole_frame") or det_in_roi(d["box"], poly, "center"))]
            add_overlays(dets, lambda d, _l=label: f"{_l} {d['conf']:.2f}")
            self._track_and_post(cam_id, code, dets, frame, alert_code, now,
                                 label=label)

        elif code == "weapon":
            dets = [d for d in results.get(("weapon", cam_id), [])
                    if d["conf"] >= conf_floor and det_in_roi(d["box"], poly, "center")]
            add_overlays(dets, lambda d: f"WEAPON {d['conf']:.2f}")
            self._track_and_post(cam_id, code, dets, frame, alert_code, now,
                                 label="Weapon")

        elif code == "plate_color":
            # Reuse the COCO vehicle boxes (the coco model already ran for this
            # camera because plate_color's model is "coco"). Localise each
            # vehicle's plate classically and classify its background colour.
            save_snaps = bool(self._param(feat, spec, "save_snapshots", False))
            det = self._plate_detectors.get(cam_id)
            if det is None:
                det = PlateColorDetector()
                self._plate_detectors[cam_id] = det
            vehicles = [d for d in results.get(("coco", cam_id), [])
                        if d["cls"] in COCO_VEHICLES
                        and d["conf"] >= conf_floor
                        and det_in_roi(d["box"], poly, "bottom")]
            found = []
            for vd in vehicles:
                pr = det.detect(frame, vd["box"])
                if pr is None:
                    continue
                found.append(pr)
                overlays.append({"box": pr["box"], "color": color,
                                 "label": f"{pr['color_name']} plate"})
            self._evaluate_plate_color(cam_id, code, found, frame, alert_code,
                                        now, save_snaps)

        elif code == "theft":
            self._eval_theft(cam_id, code, feat, spec, frame, w, h, poly,
                             alert_code, now, overlays, color)

        elif code == "abnormal_activity":
            self._evaluate_activity(cam_id, code, spec, feat, frame, w, h, poly,
                                    conf_floor, alert_code, now, overlays, color,
                                    results)

        elif code == "vehicle_collision":
            self._evaluate_collision(cam_id, code, spec, feat, frame, w, h, poly,
                                     conf_floor, alert_code, now, overlays, color,
                                     results)

    @staticmethod
    def _is_ppe_violation(name):
        n = (name or "").lower().replace("_", "-").replace(" ", "-")
        # PPE datasets label violations as "no-helmet", "no-hardhat", "no-mask",
        # "no-safety-vest", etc. Treat any explicit negative class as a breach.
        return n.startswith("no-") or "without" in n

    @staticmethod
    def _is_negative_fire_class(name):
        # Fire models usually carry a negative class ("No fire", "neutral",
        # "normal", "none"); those must never raise an alert.
        n = (name or "").lower()
        return (n.startswith("no") or "neutral" in n
                or "normal" in n or "none" in n)

    @staticmethod
    def _is_fire(name):
        # Positive FIRE classes only: fire / flame, excluding smoke and the
        # negative class. Keeps the fire feature about actual flames.
        if DetectionWorker._is_negative_fire_class(name):
            return False
        n = (name or "").lower()
        return "fire" in n or "flame" in n

    @staticmethod
    def _is_smoke(name):
        # Positive SMOKE classes only, so smoke routes to its own feature/alert.
        if DetectionWorker._is_negative_fire_class(name):
            return False
        n = (name or "").lower()
        return "smoke" in n

    # ---------- tracking + posting ----------
    def _track_and_post(self, cam_id, code, dets, frame, alert_code, now, label):
        tracker = self.trackers[(cam_id, code)]
        boxes = [d["box"] for d in dets]
        assigned = tracker.update(boxes, now)
        for (track, box), det in zip(assigned, dets):
            if now - track.posted_at < POST_INTERVAL_SECONDS and track.posted_at:
                continue
            track.posted_at = now
            object_key = f"{code}:{cam_id}:{track.id}"
            # label may be a plain string or a per-detection function, so a
            # feature like restricted-area can say "Person..." or "Vehicle..."
            # depending on what was actually detected.
            det_label = label(det) if callable(label) else label
            snap = self._save_snapshot(frame, [(box, f"{det_label} {det['conf']:.2f}")], code)
            self._post(cam_id, alert_code, det["conf"], object_key, snap,
                       {"feature": code, "label": det_label, "box": [round(v) for v in box],
                        "class": det.get("name")})

    def _track_and_post_group(self, cam_id, code, dets, frame, alert_code, now,
                              label, singular):
        """Raise ONE alert covering ALL current detections at once.

        Used by restricted-area and PPE. Every detection in `dets` (already
        filtered to the ROI) is boxed on a single snapshot and the whole group
        is reported in ONE alert, instead of one alert per person. The
        object_key is STABLE per camera+feature (no per-object id), so every
        repeat folds into the same server-side incident: two people entering a
        restricted zone is a single alert for both, not two.

        Posting is throttled to POST_INTERVAL_SECONDS so a steady scene is a
        handful of POSTs (which the server folds into one incident), not one
        per frame. When the zone clears, the state resets so the next entry
        posts promptly; if it has been quiet long enough the server will have
        auto-closed the incident, making that a fresh alert.

          label    - plain string, or a per-detection function returning the
                     box caption (restricted-area uses this to say "Person" vs
                     "Vehicle" per detection).
          singular - singular noun for the group summary ("intruder").
        """
        key = (cam_id, code)
        state = self._group_state.setdefault(key, {"count": 0, "posted_at": 0.0})

        if not dets:
            # Zone cleared: reset the count so a later entry is treated as new.
            state["count"] = 0
            return

        # One post per throttle window keeps traffic low and lets the server
        # fold repeats into a single incident while the group persists.
        if state["posted_at"] and now - state["posted_at"] < POST_INTERVAL_SECONDS:
            return

        count = len(dets)
        state["count"] = count
        state["posted_at"] = now

        boxes = [(d["box"], (label(d) if callable(label) else label)) for d in dets]
        conf = max((d["conf"] for d in dets), default=0.5)
        noun = singular if count == 1 else f"{singular}s"
        snap = self._save_snapshot(frame, boxes, code,
                                   extra_text=f"{count} {noun}")
        # STABLE key (no per-object id) => all detections fold into one incident.
        object_key = f"{code}:{cam_id}"
        self._post(cam_id, alert_code, conf, object_key, snap, {
            "feature": code,
            "count": count,
            "label": singular,
            "boxes": [[round(v) for v in d["box"]] for d in dets],
        })

    def _post_group_count(self, cam_id, code, dets, frame, alert_code, now,
                          label, min_count):
        """Raise ONE alert for all detections of a counting feature at once.

        Used by crowd gathering. Every detection in `dets` (already filtered to
        the ROI) is boxed on a single snapshot and the total count is reported
        in one alert. A fresh alert is raised only when the count CHANGES while
        the condition holds (e.g. 4 people -> 5 people), so a steady scene is
        one incident, not a stream of duplicates. Posting is throttled to
        POST_INTERVAL_SECONDS so detector jitter between two neighbouring counts
        cannot spam the alert feed.

          label      - singular noun for the counted object ("person")
          min_count  - the condition only fires at or above this count (crowd
                       uses people_threshold + 1).
        """
        key = (cam_id, code)
        state = self._group_state.setdefault(key, {"count": 0, "posted_at": 0.0})
        count = len(dets)

        if count < min_count:
            # Condition cleared: reset so the next occurrence posts fresh.
            state["count"] = 0
            return
        if count == state["count"]:
            return  # same count already alerted -> nothing new to report
        if state["posted_at"] and now - state["posted_at"] < POST_INTERVAL_SECONDS:
            return  # throttle flicker between adjacent counts

        state["count"] = count
        state["posted_at"] = now

        noun = label if count == 1 else f"{label}s"
        boxes = [(d["box"], label) for d in dets]
        conf = max((d["conf"] for d in dets), default=0.5)
        snap = self._save_snapshot(frame, boxes, code, extra_text=f"{count} {noun}")
        # Keyed by count so each distinct total is its own incident server-side,
        # matching the "count change = new alert" rule.
        object_key = f"{code}:{cam_id}:{count}"
        self._post(cam_id, alert_code, conf, object_key, snap, {
            "feature": code,
            "count": count,
            "label": label,
            "boxes": [[round(v) for v in d["box"]] for d in dets],
        })

    def _evaluate_parking(self, cam_id, code, vehicles, frame, alert_code, now):
        """Smart illegal-parking alerting (one alert per genuinely new vehicle).

        Vehicles are matched between frames by position (IoU), so a vehicle that
        simply remains parked is remembered and never re-alerted, and a vehicle
        leaving raises nothing. Only when a vehicle appears where there was none
        do we open a short capture window, keep the sharpest frame (highest
        average confidence) over PARK_CAPTURE_SECONDS, and post a single alert
        showing every vehicle then in the zone (the arrivals plus the ones
        already parked).
        """
        state = self._parking_state.setdefault((cam_id, code), {
            "known": [],          # [{box, last_seen}] vehicles already alerted
            "capturing": False,
            "capture_end": 0.0,
            "best_score": -1.0,
            "best_frame": None,
            "best_dets": None,
        })
        known = state["known"]

        # 1. Match each current detection to a known (already-alerted) vehicle
        #    by IoU. Matched ones refresh that vehicle's position + last_seen;
        #    the rest are genuine new arrivals.
        matched = set()
        new_dets = []
        for d in vehicles:
            best_i, best_iou = -1, PARK_MATCH_IOU
            for i, k in enumerate(known):
                if i in matched:
                    continue
                score = iou(d["box"], k["box"])
                if score >= best_iou:
                    best_iou, best_i = score, i
            if best_i >= 0:
                known[best_i]["box"] = d["box"]
                known[best_i]["last_seen"] = now
                matched.add(best_i)
            else:
                new_dets.append(d)

        # 2. Forget vehicles not seen for a while (they drove off). Pruning never
        #    raises an alert. Flicker shorter than PARK_FORGET_SECONDS is bridged
        #    because unmatched-but-recent vehicles stay in `known`.
        state["known"] = [k for k in known if now - k["last_seen"] <= PARK_FORGET_SECONDS]
        known = state["known"]

        # 3. A new arrival opens (or extends) the capture window, and the new
        #    vehicle is registered immediately so it is not re-counted as new on
        #    the following frames while we are still capturing.
        if new_dets:
            if not state["capturing"]:
                state["capturing"] = True
                state["capture_end"] = now + PARK_CAPTURE_SECONDS
                state["best_score"] = -1.0
                state["best_frame"] = None
                state["best_dets"] = None
            for d in new_dets:
                known.append({"box": d["box"], "last_seen": now})

        # 4. While capturing, keep only the sharpest frame seen so far. The
        #    frame score is the AVERAGE confidence across all vehicles in it.
        if state["capturing"]:
            count = len(vehicles)
            if count > 0:
                frame_score = sum(d["conf"] for d in vehicles) / count
                if frame_score > state["best_score"]:
                    state["best_score"] = frame_score
                    state["best_frame"] = frame.copy()
                    state["best_dets"] = list(vehicles)
            # 5. Window elapsed -> emit one alert from the best frame.
            if now >= state["capture_end"]:
                self._finalize_parking(cam_id, code, state, alert_code)

    def _finalize_parking(self, cam_id, code, state, alert_code):
        """Post the single best-confidence frame gathered during the window."""
        state["capturing"] = False
        frame = state["best_frame"]
        dets = state["best_dets"] or []
        state["best_frame"] = None
        state["best_dets"] = None
        if frame is None or not dets:
            return

        count = len(dets)
        score = max(0.0, min(1.0, state["best_score"]))
        noun = "vehicle" if count == 1 else "vehicles"
        boxes = [(d["box"], d.get("name", "vehicle")) for d in dets]
        snap = self._save_snapshot(frame, boxes, code, extra_text=f"{count} {noun}")
        # A unique object id per event means the server stores each new-vehicle
        # occurrence as its own incident (with this one, best, snapshot) rather
        # than folding it into an earlier one.
        object_key = f"{code}:{cam_id}:{uuid.uuid4().hex[:12]}"
        self._post(cam_id, alert_code, score, object_key, snap, {
            "feature": code,
            "count": count,
            "label": "vehicle",
            "boxes": [[round(v) for v in d["box"]] for d in dets],
        })

    # ---------- abnormal activity (action recognition) ----------
    # ---------- vehicle collision (hybrid: model + heuristic) ----------
    def _evaluate_collision(self, cam_id, code, spec, feat, frame, w, h, poly,
                            conf_floor, alert_code, now, overlays, color, results):
        """Detect a vehicle collision by fusing the accident model with motion.

        The accident model emits two classes: 'accident' (a visual crash box)
        and 'vehicle'. We feed the 'vehicle' boxes to the motion heuristic
        (CollisionDetector) and take the 'accident' boxes as the visual score.
        The final decision is OR/max: a collision is reported if EITHER the
        model sees an accident at/above its confidence floor, OR the heuristic's
        behavioural score crosses its threshold. One alert per accident -- the
        same crashed pair (or an ongoing model box in the same place) does not
        re-alert while it persists; a genuinely new crash does.
        """
        dets = results.get(("accident", cam_id), [])
        acc_conf_floor = float(self._param(feat, spec, "accident_confidence", 0.45))
        heur_threshold = float(self._param(feat, spec, "heuristic_threshold", 0.60))

        # Split the model output by class name (robust to id ordering).
        accidents, vehicles = [], []
        for d in dets:
            name = (d.get("name") or "").lower()
            if not det_in_roi(d["box"], poly, "bottom"):
                continue
            if name == "accident":
                if d["conf"] >= acc_conf_floor:
                    accidents.append(d)
            else:  # 'vehicle' (cars, bikes, buses, trucks are all this class here)
                if d["conf"] >= conf_floor:
                    vehicles.append(d)

        # Always outline vehicles so the live feed shows what is tracked.
        for d in vehicles:
            overlays.append({"box": d["box"], "color": (180, 180, 180),
                             "label": "vehicle"})

        # --- Behavioural score from the motion heuristic ---
        clf = self._collision.get((cam_id, code))
        if clf is None:
            clf = CollisionDetector()
            self._collision[(cam_id, code)] = clf
        heur = clf.update(vehicles, now)

        # --- Fuse (OR / max) ---
        fired = None   # {box, score, key, source}
        if accidents:
            top = max(accidents, key=lambda d: d["conf"])
            fired = {"box": top["box"], "score": float(top["conf"]),
                     # The visual model gives no stable object id, so key by a
                     # coarse grid cell of the accident box -> the same crash in
                     # roughly the same place stays one accident.
                     "key": self._collision_grid_key(top["box"], w, h),
                     "source": "model"}
        if heur and heur["score"] >= heur_threshold:
            if fired is None or heur["score"] >= fired["score"]:
                fired = {"box": heur["box"], "score": heur["score"],
                         "key": f"pair:{heur['ids']}", "source": "heuristic"}

        if fired is None:
            return

        # Draw the collision box prominently.
        overlays.append({"box": fired["box"], "color": color,
                         "label": f"COLLISION {fired['score']:.2f}"})

        # --- One alert per accident ---
        posted = self._collision_posted.setdefault((cam_id, code), {})
        last = posted.get(fired["key"], 0.0)
        if last and now - last < COLLISION_FORGET_SECONDS:
            # Same accident still on screen -> do not re-alert.
            posted[fired["key"]] = now  # keep it fresh while visible
            return
        # Expire stale keys so memory does not grow and an old spot can alert
        # again much later (a genuinely new crash there).
        for k in [k for k, t in posted.items() if now - t > COLLISION_FORGET_SECONDS]:
            del posted[k]
        posted[fired["key"]] = now

        snap = self._save_snapshot(frame, [(fired["box"], "COLLISION")], code,
                                   extra_text="Vehicle collision")
        object_key = f"{code}:{cam_id}:{uuid.uuid4().hex[:10]}"
        self._post(cam_id, alert_code, fired["score"], object_key, snap, {
            "feature": code,
            "label": "vehicle_collision",
            "source": fired["source"],          # model | heuristic
            "box": [round(v) for v in fired["box"]],
            "vehicles_in_view": len(vehicles),
        })
        log.info("Collision alert cam=%s source=%s score=%.2f",
                 cam_id, fired["source"], fired["score"])

    def _evaluate_plate_color(self, cam_id, code, found, frame, alert_code,
                              now, save_snapshots):
        """Post one PLATE_COLOR display event per tracked vehicle+colour.

        Tracked per vehicle (IoU) so a vehicle scrolling past raises one event,
        and a different colour on a new vehicle raises a new one. No email is
        sent (the server treats PLATE_COLOR as display-only); the event is
        recorded and surfaced via /api/display/ticker for the external display.
        The save_snapshots per-camera toggle controls whether a plate crop is
        stored with the alert.
        """
        if not found:
            return
        tracker = self.trackers[(cam_id, code)]
        boxes = [p["box"] for p in found]
        assigned = tracker.update(boxes, now)
        for (track, box), pr in zip(assigned, found):
            if track.posted_at and now - track.posted_at < POST_INTERVAL_SECONDS:
                continue
            track.posted_at = now
            object_key = f"{code}:{cam_id}:{track.id}:{pr['color_code']}"
            snap = None
            if save_snapshots:
                snap = self._save_snapshot(
                    frame, [(pr["box"], f"{pr['color_name']} plate")], code)
            self._post(cam_id, alert_code, pr["conf"], object_key, snap, {
                "feature": code,
                "plate_color_code": pr["color_code"],
                "color_name": pr["color_name"],
                "box": [round(v) for v in box],
            })

    @staticmethod
    def _collision_grid_key(box, w, h):
        """Coarse grid cell of a box centre, so a persistent model box in the
        same spot is treated as one accident rather than re-alerting."""
        x1, y1, x2, y2 = box
        cx, cy = (x1 + x2) / 2.0, (y1 + y2) / 2.0
        gx = int(cx / max(1.0, w) * 8)
        gy = int(cy / max(1.0, h) * 8)
        return f"grid:{gx}:{gy}"

    # ---------- camera tampering (always-on) ----------
    TAMPER_LABELS = {
        "blocked":   "Camera blocked",
        "defocused": "Camera defocused",
        "scene":     "Camera moved",
    }

    def _evaluate_tamper(self, cam_id, cam, frame, now, overlays):
        """Run tampering analysis for one camera and POST on sustained tamper.

        One alert per camera per day is enforced server-side (the CAMERA_TAMPER
        dedup window is a full day keyed by camera), so here we just avoid
        re-POSTing a still-tampered camera every tick via a local cooldown.
        """
        det = self._tamper.get(cam_id)
        if det is None:
            det = TamperDetector()
            self._tamper[cam_id] = det

        result = det.check(frame, now)
        if result is None:
            return
        reason, detail = result
        label = self.TAMPER_LABELS.get(reason, "Camera tampered")

        # Always surface it on the live feed while tampered.
        h, w = frame.shape[:2]
        overlays.append({"box": (0, 0, w, h),
                         "color": FEATURE_COLORS.get("weapon", (0, 0, 255)),
                         "label": f"TAMPER: {label}"})

        # Local cooldown so a sustained tamper is POSTed at most once per day
        # from this worker; the server also dedups per camera per day.
        last = self._tamper_posted.get(cam_id, 0.0)
        if last and now - last < 86400:
            return
        self._tamper_posted[cam_id] = now

        alert_code = (self.catalog.get("camera_tamper", {}) or {}).get(
            "alert_type_code", "CAMERA_TAMPER")
        snap = self._save_snapshot(frame, [((0, 0, w, h), label)], "camera_tamper",
                                   extra_text=label)
        # Keyed only by camera so every detection that day folds into the one
        # incident (the server's day-long dedup window does the folding).
        object_key = f"camera_tamper:{cam_id}"
        self._post(cam_id, alert_code, 0.9, object_key, snap, {
            "feature": "camera_tamper",
            "label": "camera_tamper",
            "tamper_reason": reason,       # blocked | defocused | scene
            "tamper_label": label,
            "detail": detail,
        })
        log.info("Tamper alert cam=%s reason=%s detail=%s", cam_id, reason, detail)

    def _evaluate_activity(self, cam_id, code, spec, feat, frame, w, h, poly,
                           conf_floor, alert_code, now, overlays, color, results):
        """Detect abnormal human activity and alert once per activity.

        Pose persons (inside the ROI) feed the ActionClassifier, which labels
        each person running / falling / fighting. People doing the SAME abnormal
        action are grouped into one "activity". Alerting rule (as specified):
        one alert per activity, and a fresh alert only when that activity's
        headcount EXCEEDS its previous maximum (e.g. 2 fighting -> 3 fighting).
        The clearest face of each involved person is cropped and stored so an
        employee face database can name them later.
        """
        key = (cam_id, code)

        # One classifier instance per camera+feature, carrying its own windows.
        clf = self._action_classifiers.get(key)
        if clf is None:
            clf = ActionClassifier(
                self.models,
                window_seconds=float(self._param(feat, spec, "window_seconds", 1.5)),
                action_threshold=float(self._param(feat, spec, "action_threshold", 0.5)),
            )
            self._action_classifiers[key] = clf

        # Pose detections for this camera, filtered to the ROI and the person
        # confidence floor.
        persons = [p for p in results.get(("pose", cam_id), [])
                   if p.get("conf", 0.0) >= conf_floor
                   and det_in_roi(p["box"], poly, "bottom")]

        abnormal = clf.update(persons, now)

        # Always outline everyone the classifier is watching, and label anyone
        # currently abnormal, so the live feed shows the activity as it happens.
        abnormal_ids = {a["track_id"] for a in abnormal}
        for a in abnormal:
            lbl = self.ACTIVITY_LABELS.get(a["action"], a["action"].title())
            overlays.append({"box": a["box"], "color": color,
                             "label": f"{lbl} {a['conf']:.2f}"})

        if not abnormal:
            return

        # Group abnormal people by their action label.
        groups = defaultdict(list)
        for a in abnormal:
            groups[a["action"]].append(a)

        state = self._activity_state.setdefault(key, {})  # action -> max_count

        for action, members in groups.items():
            count = len(members)
            prev_max = state.get(action, 0)
            # The rule: alert the first time this activity is seen, and again
            # ONLY when its headcount exceeds the previous maximum. People
            # leaving (count dropping) never re-alerts; a newcomer that pushes
            # the count to a new high does.
            if count <= prev_max:
                continue
            state[action] = count

            label = self.ACTIVITY_LABELS.get(action, action.title())
            member_boxes = [(m["box"], f"{label}") for m in members]

            # Crop the clearest face of each involved person (best-effort).
            face_url = None
            face_count = 0
            try:
                face_url, face_count = self._crop_faces_for_activity(
                    cam_id, code, action, frame, members)
            except Exception:
                log.exception("Face crop failed for activity on camera %s", cam_id)

            conf = max((m["conf"] for m in members), default=0.5)
            snap = self._save_snapshot(
                frame, member_boxes, code,
                extra_text=f"Abnormal activity ({label}) x{count}")
            # Unique id per (activity, new-max) so the server stores each as its
            # own incident rather than folding repeats into one.
            object_key = f"{code}:{cam_id}:{action}:{count}:{uuid.uuid4().hex[:8]}"
            self._post(cam_id, alert_code, conf, object_key, snap, {
                "feature": code,
                "label": "abnormal_activity",
                "activity": action,              # machine code: fighting/falling/running
                "activity_label": label,         # human label for the UI bracket
                "people": count,
                "faces_captured": face_count,
                "face_crop_url": face_url,
                "boxes": [[round(v) for v in m["box"]] for m in members],
            })

        # Reset an activity's max once it has fully stopped, so the NEXT time it
        # occurs it alerts fresh. (An action absent this tick is decaying.)
        for action in list(state):
            if action not in groups:
                state[action] = 0

    def _crop_faces_for_activity(self, cam_id, code, action, frame, members):
        """Crop the clearest face of each involved person into one strip image.

        Faces are detected across the frame, each assigned to the member whose
        box best contains it, and the highest-confidence face per member is kept.
        The crops are tiled side by side into a single JPEG saved under the
        snapshots folder; its URL is returned for the alert. Returns
        (url_or_None, face_count). Safe no-op when no face model is installed.
        """
        faces = self.models.infer_faces(frame)
        if not faces:
            return None, 0

        # Best face per member (highest conf whose centre lies in the member box).
        best = {}  # member index -> (conf, face_box)
        for f in faces:
            fx1, fy1, fx2, fy2 = f["box"]
            fcx, fcy = (fx1 + fx2) / 2.0, (fy1 + fy2) / 2.0
            for mi, m in enumerate(members):
                mx1, my1, mx2, my2 = m["box"]
                if mx1 <= fcx <= mx2 and my1 <= fcy <= my2:
                    if f["conf"] > best.get(mi, (0.0, None))[0]:
                        best[mi] = (f["conf"], f["box"])
                    break
        if not best:
            return None, 0

        crops = []
        for _, (_, fbox) in sorted(best.items()):
            x1, y1, x2, y2 = [int(v) for v in fbox]
            x1, y1 = max(0, x1), max(0, y1)
            x2, y2 = min(frame.shape[1], x2), min(frame.shape[0], y2)
            if x2 <= x1 or y2 <= y1:
                continue
            crop = frame[y1:y2, x1:x2]
            if crop.size == 0:
                continue
            # Normalise each crop to a common height so the strip tiles cleanly.
            target_h = 160
            scale = target_h / crop.shape[0]
            crop = cv2.resize(crop, (max(1, int(crop.shape[1] * scale)), target_h))
            crops.append(crop)

        if not crops:
            return None, 0

        strip = crops[0] if len(crops) == 1 else cv2.hconcat(crops)
        name = f"{code}-{action}-faces-{uuid.uuid4().hex}.jpg"
        path = os.path.join(SNAPSHOT_DIR, name)
        try:
            cv2.imwrite(path, strip, [int(cv2.IMWRITE_JPEG_QUALITY), 85])
        except Exception as exc:
            log.warning("Could not write face crop %s: %s", path, exc)
            return None, len(crops)
        return f"/snapshots/{name}", len(crops)

    def _eval_theft(self, cam_id, code, feat, spec, frame, w, h, poly, alert_code,
                    now, overlays, color):
        key = (cam_id, code)
        guard = self.theft_guards.get(key)
        if guard is None:
            guard = TheftGuard(
                sensitivity=float(self._param(feat, spec, "sensitivity", 0.25)),
                trigger_frames=int(self._param(feat, spec, "trigger_frames", 5)))
            self.theft_guards[key] = guard

        # The guarded region is the ROI's bounding box.
        if poly:
            xs = [p[0] for p in poly]
            ys = [p[1] for p in poly]
            x1, y1, x2, y2 = int(min(xs)), int(min(ys)), int(max(xs)), int(max(ys))
        else:
            x1, y1, x2, y2 = 0, 0, w, h
        crop = frame[max(0, y1):max(0, y2), max(0, x1):max(0, x2)]
        diff, fired = guard.score(crop)
        # Always outline the guarded object on the live feed.
        overlays.append({"box": (x1, y1, x2, y2), "color": color,
                         "label": f"Guarded ({diff:.2f})" if guard.reference is not None
                                  else "Guard: learning"})
        if fired:
            tracker = self.trackers[key]
            if now - getattr(tracker, "_theft_last", 0.0) < POST_INTERVAL_SECONDS \
                    and getattr(tracker, "_theft_last", 0.0):
                return
            tracker._theft_last = now
            object_key = f"{code}:{cam_id}"
            snap = self._save_snapshot(frame, [((x1, y1, x2, y2),
                                                f"Object moved ({diff:.2f})")], code)
            self._post(cam_id, alert_code, min(0.99, diff), object_key, snap,
                       {"feature": code, "change_score": round(diff, 3)})

    # ---------- live annotated frame ----------
    def _write_live_frame(self, cam_id, cam_name, frame, overlays, rois):
        """Draw current detections + ROIs and publish the live frame atomically.

        The web tier streams these files as the live feed, so the browser shows
        exactly what the models see. Written to a temp file then renamed, so a
        reader never sees a half-written JPEG.
        """
        img = frame
        h, w = img.shape[:2]
        scale = 1.0
        if w > LIVE_MAX_WIDTH:
            scale = LIVE_MAX_WIDTH / float(w)
            img = cv2.resize(img, (LIVE_MAX_WIDTH, int(h * scale)))
        else:
            img = img.copy()

        def sc(v):
            return int(v * scale)

        # Faint ROI outlines first.
        for poly, color in rois:
            if poly and len(poly) >= 2:
                pts = np.array([[sc(px), sc(py)] for px, py in poly], dtype=np.int32)
                cv2.polylines(img, [pts], True, color, 1)

        # Detection boxes + labels.
        for ov in overlays:
            x1, y1, x2, y2 = [sc(v) for v in ov["box"]]
            color = ov.get("color", (0, 0, 255))
            cv2.rectangle(img, (x1, y1), (x2, y2), color, 2)
            label = ov.get("label")
            if label:
                cv2.putText(img, label, (x1, max(14, y1 - 6)),
                            cv2.FONT_HERSHEY_SIMPLEX, 0.5, color, 2)

        banner = f"{cam_name}  {datetime.now().strftime('%H:%M:%S')}"
        cv2.putText(img, banner, (8, 20), cv2.FONT_HERSHEY_SIMPLEX, 0.6,
                    (0, 255, 255), 2)

        path = os.path.join(LIVE_FRAME_DIR, f"cam_{cam_id}.jpg")
        tmp = f"{path}.{uuid.uuid4().hex}.tmp"
        # Encode to a JPEG buffer explicitly (cv2.imwrite picks the format from
        # the file extension, and our temp file ends in ".tmp" which OpenCV does
        # not recognise -- that raised "could not find a writer"). imencode is
        # told the format directly, so the temp name can be anything.
        try:
            ok, buf = cv2.imencode(".jpg", img, [int(cv2.IMWRITE_JPEG_QUALITY), 75])
            if ok:
                with open(tmp, "wb") as fh:
                    fh.write(buf.tobytes())
                os.replace(tmp, path)   # atomic on the same filesystem
        except Exception:
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass
            raise

    # ---------- snapshot + ingest ----------
    def _save_snapshot(self, frame, boxes, code, extra_text=""):
        img = frame.copy()
        for box, text in boxes:
            x1, y1, x2, y2 = [int(v) for v in box]
            cv2.rectangle(img, (x1, y1), (x2, y2), (0, 0, 255), 2)
            if text:
                cv2.putText(img, text, (x1, max(15, y1 - 6)),
                            cv2.FONT_HERSHEY_SIMPLEX, 0.5, (0, 0, 255), 2)
        banner = f"{code}  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
        if extra_text:
            banner += f"  |  {extra_text}"
        cv2.putText(img, banner, (8, 22), cv2.FONT_HERSHEY_SIMPLEX, 0.6,
                    (0, 255, 255), 2)
        name = f"{code}-{uuid.uuid4().hex}.jpg"
        path = os.path.join(SNAPSHOT_DIR, name)
        try:
            cv2.imwrite(path, img, [int(cv2.IMWRITE_JPEG_QUALITY), 80])
        except Exception as exc:
            log.warning("Could not write snapshot %s: %s", path, exc)
            return None
        return f"/snapshots/{name}"

    def _post(self, camera_id, alert_type_code, conf, object_key, snapshot_url, meta):
        # Record this alert time for adaptive FPS scheduling.
        self._mark_alert(camera_id, time.monotonic())
        payload = {
            "camera_id": camera_id,
            "alert_type_code": alert_type_code,
            "confidence_score": round(float(conf), 4),
            "detected_at": utcnow_iso(),
            "external_object_id": object_key,
            "external_event_id": uuid.uuid4().hex,
            "detection_metadata": meta,
        }
        if snapshot_url:
            payload["snapshot_url"] = snapshot_url
        try:
            r = self.session.post(f"{API_BASE}/api/alerts/ingest",
                                  json=payload, timeout=10)
            if r.status_code >= 300:
                log.warning("Ingest rejected (%s): %s", r.status_code, r.text[:200])
            else:
                log.info("Alert %s cam=%s obj=%s conf=%.2f",
                         alert_type_code, camera_id, object_key, conf)
        except Exception as exc:
            log.warning("Failed to POST detection: %s", exc)

    # ---------- main loop ----------
    def run(self):
        log.info("Detection worker starting. API=%s device=%s fps=%s",
                 API_BASE, DEVICE, DETECTOR_FPS)
        self.refresh_config()
        if not self.streams:
            log.info("No cameras have detection features enabled yet. Waiting...")

        # The run loop ticks at the ACTIVE camera rate (fastest tier).
        # Per-camera scheduling inside tick() ensures each camera only runs
        # at its own rate. This means idle cameras are skipped most ticks
        # while active cameras still get their full FPS.
        active_fps = DETECTOR_FPS * (ADAPTIVE_ACTIVE_MULT if ADAPTIVE_FPS_ENABLED else 1.0)
        period = 1.0 / max(0.5, active_fps)
        try:
            while True:
                start = time.monotonic()
                if time.monotonic() - self._last_config > CONFIG_REFRESH_SECONDS:
                    self.refresh_config()
                    self._last_config = time.monotonic()
                self.tick()
                elapsed = time.monotonic() - start
                if elapsed < period:
                    time.sleep(period - elapsed)
        except KeyboardInterrupt:
            log.info("Shutting down (Ctrl+C).")
        finally:
            for s in self.streams.values():
                s.stop()



# ==========================================================
# AUTO ENGINE BUILD  (runs on first start on any new machine)
# ==========================================================
# TensorRT .engine files are compiled for a specific GPU + TensorRT + CUDA
# version. They cannot be shipped with the codebase and must be built on the
# machine that will run the detector.
#
# This function runs automatically when detector.py starts. It checks every
# model's .pt file and builds a TensorRT .engine for it if:
#   (a) no .engine exists yet, OR
#   (b) the existing .engine was built on a DIFFERENT GPU (detected by a
#       small fingerprint file <name>.engine.gpu that records the GPU name
#       and TensorRT version when the engine was built).
#
# On a new server:
#   1. pip install -r requirements-detector.txt
#   2. python detector.py
#   → engines auto-build (10–30 min once), then the detector starts normally.
#   → On every subsequent start the fingerprint matches and build is skipped.
#
# On the developer machine (this machine):
#   → engines already exist and the fingerprint matches → build is skipped.
#   → Zero friction.
#
# WORKSPACE: defaults to DETECTOR_ENGINE_WORKSPACE in .env (default 1024 MB).
#   Set to 0 to disable the workspace cap (uses TensorRT's auto-allocation).
# BATCH:     defaults to DETECTOR_ENGINE_BATCH in .env (default 8).
#   Set to 16 for 70+ cameras.
# AUTO_BUILD: set DETECTOR_ENGINE_AUTO_BUILD=false in .env to disable this
#   feature entirely (e.g. if you manage engines via Docker image layers).

ENGINE_AUTO_BUILD    = _env_bool("DETECTOR_ENGINE_AUTO_BUILD", True)
ENGINE_WORKSPACE_MB  = _env_int("DETECTOR_ENGINE_WORKSPACE", 1024)
ENGINE_BATCH         = _env_int("DETECTOR_ENGINE_BATCH", 8)


def _engine_fingerprint():
    """A string that uniquely identifies this GPU + TensorRT + CUDA combo.
    If this changes, any existing engine is incompatible and must be rebuilt."""
    try:
        import tensorrt as trt
        trt_ver = trt.__version__
    except ImportError:
        trt_ver = "notrt"
    try:
        import torch
        cuda_ver = torch.version.cuda or "nocuda"
        if torch.cuda.is_available():
            gpu_name = torch.cuda.get_device_name(0).replace(" ", "_")
        else:
            gpu_name = "cpu"
    except ImportError:
        cuda_ver = "notorch"
        gpu_name = "unknown"
    return f"{gpu_name}__trt{trt_ver}__cuda{cuda_ver}"


def _fingerprint_path(engine_path):
    """The small .gpu sidecar file that stores the build fingerprint."""
    return engine_path + ".gpu"


def _engine_needs_build(pt_path, engine_path):
    """True when we should build the engine: either it doesn't exist, or it
    was built on a different GPU/TensorRT/CUDA combination."""
    if not os.path.exists(engine_path):
        return True
    fp_path = _fingerprint_path(engine_path)
    if not os.path.exists(fp_path):
        # Engine exists but no fingerprint — legacy engine built before this
        # feature was added. Treat as valid so we don't force a full rebuild
        # on every existing deployment. Write the fingerprint now so future
        # starts on a different machine correctly trigger a rebuild.
        try:
            with open(fp_path, "w") as f:
                f.write(_engine_fingerprint())
        except OSError:
            pass
        return False
    try:
        with open(fp_path) as f:
            stored = f.read().strip()
        return stored != _engine_fingerprint()
    except OSError:
        return True


def _write_fingerprint(engine_path):
    """Write the GPU fingerprint after a successful build."""
    try:
        with open(_fingerprint_path(engine_path), "w") as f:
            f.write(_engine_fingerprint())
    except OSError as exc:
        log.warning("Could not write engine fingerprint for %s: %s",
                    engine_path, exc)


def _build_one_engine(pt_path, workspace_mb, batch):
    """Build a single TensorRT FP16 engine from a .pt file.

    Returns the engine path on success, None on failure.
    Writes a .gpu fingerprint sidecar after a successful build.
    """
    engine_path = os.path.splitext(pt_path)[0] + ".engine"
    model_name  = os.path.basename(pt_path)

    log.info("Building TensorRT engine for %s (workspace=%d MB, batch=%d) ...",
             model_name, workspace_mb, batch)
    t0 = time.time()
    try:
        from ultralytics import YOLO
        model = YOLO(pt_path)
        export_kwargs = dict(
            format="engine",
            half=True,
            imgsz=IMG_SIZE,
            dynamic=True,
            device=DEVICE,
            batch=batch,
        )
        if workspace_mb > 0:
            # Ultralytics expects workspace in GiB for the workspace kwarg.
            export_kwargs["workspace"] = workspace_mb / 1024.0
        out = model.export(**export_kwargs)
        dt = time.time() - t0
        if out and os.path.exists(str(out)):
            _write_fingerprint(engine_path)
            log.info("Engine built: %s  (%.0fs, %.1f MB)",
                     os.path.basename(engine_path), dt,
                     os.path.getsize(engine_path) / 1e6)
            return engine_path
        log.error("Engine build returned no file for %s (%.0fs)", model_name, dt)
        return None
    except Exception as exc:
        log.error("Engine build failed for %s: %s", model_name, exc)
        return None


def _auto_build_engines():
    """Check every configured model and build its TensorRT engine if needed.

    Called once at startup. On a machine where all engines are current, the
    fingerprint check takes <1 second and returns immediately. On a new
    machine (new GPU, new TensorRT install, fresh server) it builds the
    engines, which takes 10–30 minutes total, then starts the detector
    normally. No manual steps required.

    FIRE model is built first because it is the highest-safety-priority model.
    """
    if not ENGINE_AUTO_BUILD:
        log.info("Engine auto-build disabled (DETECTOR_ENGINE_AUTO_BUILD=false).")
        return

    # Check if CUDA is actually available. On a CPU-only machine (e.g. web
    # tier) skip silently -- detector.py will just use .pt with CPU inference.
    try:
        import torch
        if not torch.cuda.is_available():
            log.info("No CUDA GPU detected -- skipping engine auto-build.")
            return
        gpu = torch.cuda.get_device_name(0)
    except ImportError:
        log.info("PyTorch not available -- skipping engine auto-build.")
        return

    fp = _engine_fingerprint()
    log.info("Engine auto-build check | GPU: %s | fingerprint: %s", gpu, fp)

    # Sort models so fire is built first (safety priority), then the rest.
    priority_order = ["fire", "coco", "ppe", "weapon",
                      "accident", "pose", "face", "action"]
    ordered_keys = [k for k in priority_order if k in MODEL_FILES] + \
                   [k for k in MODEL_FILES if k not in priority_order]

    built  = []
    skipped = []
    failed  = []

    for key in ordered_keys:
        filename = MODEL_FILES.get(key)
        if not filename:
            continue
        pt_path = filename if os.path.isabs(filename) \
                  else os.path.join(MODELS_DIR, filename)
        if not os.path.exists(pt_path):
            # .pt not present (e.g. optional face/action model not installed).
            continue

        engine_path = os.path.splitext(pt_path)[0] + ".engine"

        if not _engine_needs_build(pt_path, engine_path):
            skipped.append(key)
            log.debug("Engine OK: %s (fingerprint matches)", key)
            continue

        reason = "not found" if not os.path.exists(engine_path) \
                 else "built on a different GPU/TensorRT version"
        log.info("Building engine for '%s' (%s) ...", key, reason)

        result = _build_one_engine(pt_path, ENGINE_WORKSPACE_MB, ENGINE_BATCH)
        if result:
            built.append(key)
        else:
            failed.append(key)
            log.warning(
                "Engine build failed for '%s'. "
                "Detector will fall back to .pt (slower but correct).", key)

    if built:
        log.info("Auto-built %d engine(s): %s", len(built), ", ".join(built))
    if skipped:
        log.info("Engine check: %d up-to-date, 0 rebuilt.", len(skipped))
    if failed:
        log.warning("Engine build failed for: %s. "
                    "These models will run from .pt files.", ", ".join(failed))


if __name__ == "__main__":
    _auto_build_engines()
    DetectionWorker().run()

