# Baldota Enterprise AI Security Surveillance Platform

Phase 1: backend, database and frontend for an enterprise video-surveillance
alerting platform. Receives alert events from an external AI detection service
and routes real-time safety/security alerts to the right people by email.

**Not in scope:** AI model selection, training or inference. The platform does
no continuous stream processing: it never holds RTSP streams open, and the
future detection service is a *client* that calls `POST /api/alerts/ingest`.
That is what keeps the web tier light regardless of camera count. The one
exception is **on-demand live view** (see below), which opens a single stream
only while a person is actively watching one camera and closes it the instant
they look away.

## Stack

| Piece | Choice |
|---|---|
| Backend | Python 3.11 + FastAPI (single file, `main.py`) |
| Database | PostgreSQL (psycopg2, raw SQL) |
| Auth | BNest SSO (inlined in `main.py`), local password fallback |
| Frontend | `index.html` - plain HTML, CSS and JavaScript |
| Email | Internal SMTP relay |
| Scheduling | Built-in asyncio loop (no Celery, no Redis) |

## Project structure

```
project-root/
  venv/                # virtual environment - NEVER commit
  main.py              # the entire backend: config, schema, API, scheduler
  index.html           # the entire frontend
  requirements.txt     # pinned dependencies
  .env                 # secrets - NEVER commit
  .env.example
  .gitignore
  Dockerfile           # optional, for the on-prem server
  docker-compose.yml   # optional
  README.md
```

## 1. Create and activate the virtual environment

`venv/` is OS-specific and must **never** be committed or copied between
machines. Always recreate it from `requirements.txt`.

### Windows (PowerShell)
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```
If PowerShell blocks the activation script:
```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

### Windows (cmd)
```cmd
python -m venv venv
venv\Scripts\activate.bat
```

### Linux (bash)
```bash
python3 -m venv venv
source venv/bin/activate
```

## 2. Install dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## 3. Configure

```powershell
Copy-Item .env.example .env     # Windows
```
```bash
cp .env.example .env            # Linux
```

Then edit `.env`. At minimum set `DB_PASS`. Everything else has a working
default.

### Database

`DB_NAME` defaults to `AI_SECURITY_DB`, which this platform **shares with the
contract-review app**. That is safe: none of this platform's 16 table names
collide with that app's (`company_clauses`, `company_policies`,
`contracts_metadata`, `messages`, `users`). Note that the contract app's `users`
table is unrelated to this platform's `users_master`.

Two things to keep in mind when sharing a database:

- `pg_dump`/restore covers both applications together, so a restore rolls back
  both. If you ever need to back up or restore them independently, move this
  platform to its own database by changing `DB_NAME` and restarting - it will
  recreate everything there.
- Point `DB_NAME` at a database that does not exist yet and it is created
  automatically (the user then needs the `CREATEDB` privilege).

## 4. Run

```bash
python main.py
```

Open <http://localhost:8000> and sign in with `BOOTSTRAP_ADMIN_ID` /
`BOOTSTRAP_ADMIN_PASSWORD` from `.env` (default `superadmin` / `superadmin`).
**Change that password immediately.**

For auto-reload while developing:
```bash
uvicorn main:app --reload
```

### What happens automatically on first run

Nothing has to be created by hand on a new machine:

1. **The database is created** if it does not exist (skipped when pointing at an
   existing one such as `AI_SECURITY_DB`). `main.py` connects to the `postgres`
   maintenance database and issues `CREATE DATABASE`. It copies `template0`
   rather than the default `template1`, because PostgreSQL refuses to copy
   `template1` while any session is attached to it - a single idle pgAdmin tab is
   otherwise enough to break a deploy.
2. **All 15 tables and their indexes are created** (`CREATE TABLE IF NOT EXISTS`,
   so it also upgrades an existing database in place).
3. **Seed data is inserted**: the 4 roles and their permission matrix, the 5
   alert types, plants PP1/PP2/CORP, and the Hikvision/CP Plus/Dahua brands.
4. **The first Super Admin is created** from the `BOOTSTRAP_ADMIN_*` settings.
5. **An ingestion API key is generated** and printed once, if `INGEST_API_KEY`
   is blank.

The PostgreSQL user needs the `CREATEDB` privilege the first time.

## Roles

| Role | Scope |
|---|---|
| **Super Admin** | Everything - all plants, cameras, users, configuration |
| **Plant Head** | Alerts and data for their own plant; can acknowledge and export |
| **Plant IT** | Camera and technical management for their own plant |
| **Security** | Only alerts for their assigned cameras; can acknowledge |

Permissions are **not hardcoded**. They live in `role_permission` (one row per
role per module), and every access check reads that table at runtime, so
refining a role later is an `UPDATE`, not a code change.

## Alert types

| Code | Alert | Severity | Dedup | Auto-close | Re-notify |
|---|---|---|---|---|---|
| `NO_PPE` | No PPE kit detected | High | 300s | 300s | never |
| `FIRE` | Fire detection | Critical | 120s | 300s | 15 min |
| `SMOKE` | Smoke detection | Critical | 120s | 300s | 15 min |
| `ILLEGAL_PARK` | Illegal parking | Medium | 600s | 900s | never |
| `REST_AREA` | Restricted area intrusion | High | 180s | 300s | never |

Add more at runtime from **Master data -> Alert types**; the catalog is not a
fixed list.

## How alerting avoids spam (the incident model)

This is the important design decision. The detection service reports the same
condition on **every frame** it still sees it. One alert per detection would mean
thousands of emails for a single parked truck.

So an `alert_log` row is one real-world **occurrence**, with a lifetime:

```
first detection      -> create incident, send ONE round of emails
more detections      -> fold in: last_seen_at moves forward, detection_count
                        grows, best snapshot/confidence kept, NO new email
detections stop      -> incident auto-closes after its quiet window
detection after that -> a genuinely NEW occurrence, so it alerts again
```

That is what makes it *once per truck, once per fire* rather than once per frame.
A truck that never moves stays a single alert; one that leaves and returns
raises a fresh one.

- **Per-object tracking:** if the detection service sends `external_object_id`
  (a tracker id), two trucks in the same frame stay two separate incidents.
  Without it, all detections of the same type on one camera collapse into a
  single incident, which is the safe default.
- **Ongoing emergencies:** only `FIRE` and `SMOKE` set `renotify_after_seconds`,
  so they are chased every 15 minutes while still open. An incident somebody has
  already taken on (`in_progress`) is left alone.
- **Idempotency:** send `external_event_id` and a retried POST will never create
  a duplicate.

## Alert routing

When a new incident is created:

1. Active `camera_security_assignment` rows for the camera -> those guards.
2. `plant_master.plant_head_user_id` for the alert's plant -> the plant head.
3. Super Admins, filtered by their own `notification_preference`.
4. One `notification_log` row per recipient, written *before* the send is
   attempted, so a crash still leaves an auditable record and the retry sweep can
   finish the job.

Each person's **Notifications** page controls their own threshold: real-time
email at or above a chosen severity, and an optional digest for everything
quieter.

## The ingestion API (for the AI detection service)

`POST /api/alerts/ingest` with the API key in the `X-API-Key` header.

This endpoint is **never open**. Without a key, anyone able to reach the host
could inject fake alerts and trigger a mass-email storm to plant heads. Only a
hash of the key is stored, and a key can optionally be pinned to one plant and to
an IP allowlist.

```bash
curl -X POST http://localhost:8000/api/alerts/ingest \
  -H "X-API-Key: bal_your_key_here" \
  -H "Content-Type: application/json" \
  -d '{
        "camera_code": "PP1-GATE-01",
        "alert_type_code": "ILLEGAL_PARK",
        "external_object_id": "truck-7742",
        "external_event_id": "evt-2026-08-28-000123",
        "confidence_score": 0.93,
        "snapshot_url": "http://minio.local/snapshots/abc.jpg",
        "detected_at": "2026-08-28T13:45:10Z",
        "detection_metadata": {"bbox": [120, 340, 410, 700]}
      }'
```

Fields:

| Field | Notes |
|---|---|
| `camera_id` **or** `camera_code` | Required. `camera_code` is the stable id set on the camera. |
| `alert_type_code` **or** `alert_type_id` | Required, e.g. `FIRE`. |
| `external_object_id` | Optional tracker id. Makes "one alert per truck" exact. |
| `external_event_id` | Optional. Makes a retried POST idempotent. |
| `confidence_score` | Optional. Accepts 0-1 or 0-100. |
| `snapshot_url`, `video_clip_url` | Optional object-storage URLs (not raw bytes). |
| `detected_at` | Optional ISO 8601. Defaults to now. |
| `detection_metadata` | Optional JSON (bounding boxes etc.). |
| `zone_id` | Optional. Defaults to the camera's zone. |

Batch form, for edge boxes that buffer:
```json
{ "detections": [ { ... }, { ... } ] }
```

Responses: `202` accepted and queued, `401` missing/invalid key, `403` key not
allowed from that address or plant, `422` malformed payload.

Rotate or add keys directly in the `service_client` table, or set
`INGEST_API_KEY` in `.env` before first run to choose the value yourself.

## Camera health

Stream reachability is polled independently of alerting, because at 250-350
cameras "is the feed even up" is its own operational problem.

The probe is a **TCP connect to the RTSP port**, not a stream decode: decoding
350 streams would need the very media pipeline this backend stays out of. It
answers the operational question cheaply, and the AI service - already decoding
every stream - remains the authority on whether frames are really flowing.

A `camera_health_log` row is written **only on a status change**, plus one
heartbeat per camera per hour. Logging every poll for 300 cameras would add
~86,000 rows a day for no extra information. The current state is denormalized
onto `camera_master`, so the dashboard stays fast. A nightly purge enforces
`CAMERA_HEALTH_RETENTION_DAYS`.

## Live view (on-demand)

A browser cannot play RTSP directly, so the **Live** button on each camera
(Cameras page) has the server transcode that one feed to MJPEG with `ffmpeg`
and stream it to the browser. It is strictly on-demand:

- one `ffmpeg` process is started only while the live window is open, for that
  single camera;
- closing the window drops the HTTP connection, which kills the process and
  releases the camera connection immediately;
- `LIVE_VIEW_MAX_SECONDS` caps a single session so an orphaned tab cannot keep a
  stream alive forever (the browser reconnects transparently if still watching).

The camera credential in the RTSP URL is passed to `ffmpeg` only and is never
sent to the browser, which receives nothing but the video frames. Access is
gated on `cameras.can_view` and scoped, so a Security guard can only watch the
cameras assigned to them.

**Requirement:** `ffmpeg` must be installed on the server.

```powershell
winget install Gyan.FFmpeg      # Windows (or download from ffmpeg.org)
```
```bash
sudo apt install ffmpeg          # Debian/Ubuntu
```

Tuning lives in `.env`: `FFMPEG_PATH`, `LIVE_VIEW_ENABLED`, `LIVE_VIEW_FPS`,
`LIVE_VIEW_MAX_WIDTH`, `LIVE_VIEW_QUALITY`, `LIVE_VIEW_MAX_SECONDS`. MJPEG is
chosen because it needs no browser plugin or extra JS library and is truly
on-demand; for many simultaneous viewers a dedicated media server (go2rtc,
MediaMTX) serving WebRTC would scale better and is the natural next step.

## Background jobs

Run by an asyncio loop inside the app - no Celery or Redis to operate:

| Job | Every | Purpose |
|---|---|---|
| `close_stale_incidents` | 1 min | Close incidents whose detections stopped |
| `renotify_open_incidents` | 1 min | Chase still-open fire/smoke |
| `sweep_camera_health` | 5 min | Poll every active camera |
| `retry_failed_notifications` | 10 min | Recover failed emails |
| `send_digests` | 1 hr | Periodic summaries |
| `purge_old_health_logs` | daily | Retention |
| `purge_expired_sessions` | 1 hr | Housekeeping |

If you ever run more than one instance behind a load balancer, set
`ENABLE_SCHEDULER=False` on all but one so the jobs are not duplicated.

## Database schema (15 tables)

| Table | Purpose |
|---|---|
| `plant_master` | Plants (PP1, PP2, CORP, ...) |
| `zone_master` | Zones per plant, with `polygon_coordinates` JSONB |
| `camera_brand_master` | Vendor catalog and RTSP URL templates |
| `camera_master` | Cameras, plus denormalized current health |
| `camera_health_log` | Stream reachability history |
| `camera_security_assignment` | Which guards cover which cameras (many-to-many) |
| `users_master` | People, keyed on `bnest_employee_id` |
| `role_master` | The four roles |
| `role_permission` | Module-level permission matrix |
| `notification_preference` | Per-user email policy |
| `alert_type_master` | Alert catalog and incident timing |
| `alert_log` | Alert incidents (highest write volume) |
| `notification_log` | Per-recipient email audit |
| `service_client` | API keys for machine clients (hashed) |
| `user_session` | Browser sessions (token hashes) |
| `plant_logs` | General audit trail |

`alert_log` is the busiest table, so `plant_id` is denormalized onto it and it
carries indexes on `(camera_id, detected_at)`, `(plant_id, detected_at)`,
`(status, detected_at)` and the dedup lookup.

## Security notes

- Sessions use an **HttpOnly** cookie, not a token in `localStorage`, so
  injected JavaScript cannot read a session. `SameSite=Lax` is the CSRF defence.
- Passwords and API keys are hashed with **PBKDF2-HMAC-SHA256** and a per-value
  random salt, compared in constant time.
- `rtsp_url` embeds the camera password, so it is **never** returned by the
  camera list - only a masked form. The real URL is behind a Super Admin-only
  endpoint that writes an audit entry.
- All SQL uses bound parameters. Identifiers that cannot be parameterised (the
  database name) go through `psycopg2.sql.Identifier`.
- Every database value is HTML-escaped in the frontend before it reaches
  `innerHTML`.
- The last active Super Admin cannot be deactivated.
- Deactivating a user ends their sessions immediately.

Before going to production:
- set a strong `BOOTSTRAP_ADMIN_PASSWORD` and change it after first sign-in
- set `AUTH_ADAPTER=bnest` and fill the three BNest values
- set `AUTH_ALLOW_LOCAL_FALLBACK=False` once every user has a BNest identity
- put the app behind HTTPS and set `SESSION_COOKIE_SECURE=True`
- set `SMTP_SSL_VERIFY=True` once a trusted certificate is in place

## Cross-platform notes

- Same Python 3.11 on Windows and Linux.
- `venv/` is never committed; it is always rebuilt from `requirements.txt`.
- Paths use `os.path.join` against `BASE_DIR`, never hardcoded separators.
- All configuration comes from environment variables.

Recreate on Linux:
```bash
python3 -m venv venv && source venv/bin/activate
python -m pip install --upgrade pip && pip install -r requirements.txt
python main.py
```

On the target server, `main.py` creates any missing tables on startup, so
deploying is: copy the three files, recreate the venv, set `.env`, run.

## Optional: Docker

```bash
docker compose up --build
```

Brings up PostgreSQL and the app. The app still creates its own tables and seed
data on startup, so nothing extra is needed.

## Adding a dependency

Always pin exact versions with `==`. Never hand-edit anything inside `venv/`.

1. Activate the venv.
2. `pip install <pkg>`
3. `pip show <pkg>` to read the version.
4. Add `<pkg>==x.y.z` to `requirements.txt`.
5. Commit the `requirements.txt` change.

## Still to confirm with the team

- **BNest details** - paste the endpoint and Basic-Auth pair into `.env`, then
  set `AUTH_ADAPTER=bnest`.
- **SMTP relay details** - paste into `.env`. Until then alert emails are logged
  to the console rather than sent, and everything else works.
- **Inter-plant networking** - PP1, PP2 and Corporate are separate sites sharing
  one central database. Confirm site-to-site VPN/MPLS connectivity, or whether
  each plant needs a local read-replica or cache with periodic sync. This does
  not block Phase 1 but determines whether replicas are needed later.
- **MinIO / object storage** - snapshot and clip URLs are stored as given. Point
  the detection service at MinIO and it will work; this platform never stores
  raw media in the database.





  # AI Security — Models & TensorRT Engine Guide

This document describes the pretrained models used by the detection worker
(`detector.py`), how each `.pt` weight file is converted into a TensorRT
`.engine`, the full conversion procedure, and the batch-size settings that
tie the two together.

All weights load **offline** from the local models folder (`MODELS_DIR`,
default `./models`). Nothing is downloaded at runtime once the files are in
place. If a weight file is missing, only the features that need it are
disabled — everything else keeps running.

---

## 1. Pretrained Models

The worker deliberately shares models across features instead of loading one
model per feature. One general COCO model powers three features at once, and
theft/camera-tampering use classical computer vision with **no** neural model.

| Key        | File                | Base model      | Precision source | Powers these features                               | Supplied |
|------------|---------------------|-----------------|------------------|-----------------------------------------------------|----------|
| `coco`     | `yolov8s.pt`        | YOLOv8s (COCO)  | official weights | Restricted-area, crowd, illegal parking             | auto-fetch or offline |
| `ppe`      | `ppe.pt`            | YOLO (custom)   | trained          | PPE / no-helmet-no-vest detection                   | offline  |
| `fire`     | `fire.pt`           | YOLO (custom)   | trained          | Fire / smoke                                        | offline  |
| `weapon`   | `weapon.pt`         | YOLO (custom)   | trained          | Weapon detection                                    | offline  |
| `accident` | `accident.pt`       | YOLO (custom)   | trained          | Vehicle collision (fused with motion heuristic)     | offline  |
| `pose`     | `yolo11m-pose.pt`   | YOLO11m-pose    | official weights | Abnormal activity (pose / action)                   | auto-fetch or offline |
| `face`     | `face.pt`           | YOLO (custom)   | trained          | Face crop of a person in an activity                | offline  |
| `action`   | `action.pt`         | skeleton-action | optional         | Optional upgrade over the built-in motion heuristic | optional |

Notes:
- **Auto-fetch models** (`coco`, `pose`) are small, ubiquitous official YOLO
  weights that Ultralytics will download by name if the local file is absent.
  Every other model must be supplied offline.
- **Theft** uses classical region-change detection (no model).
- **Camera tampering** is always-on classical CV (dark/uniform/blur/scene-diff),
  not affected by any model or FPS scheduling.
- Model filenames can be overridden per-model in `.env`
  (`MODEL_COCO`, `MODEL_PPE`, `MODEL_FIRE`, `MODEL_WEAPON`, `MODEL_ACCIDENT`,
  `MODEL_POSE`, `MODEL_FACE`, `MODEL_ACTION`).

### Model load priority

For each model the worker loads the fastest available form and falls back
transparently on any error:

```
INT8 engine  (<name>_int8.engine)   ← only when DETECTOR_USE_INT8=true
    ↓ fallback
FP16 engine  (<name>.engine)
    ↓ fallback
PyTorch      (<name>.pt)             ← always the last resort
```

A `.engine` is roughly **2–4× faster** and uses **~2–3× less VRAM** than the
`.pt`. Engines are pinned to the exact GPU / driver / TensorRT / CUDA they were
built on, so a stale or wrong-box engine silently falls back to the `.pt` and
never kills detection.

---

## 2. Converting `.pt` → `.engine`

Conversion is done by `tools/export_engines.py`, which wraps Ultralytics'
`model.export(format="engine", ...)`. It supports two precision modes.

### FP16 (default)
- `half=True`
- ~2–4× faster than `.pt`, roughly halves VRAM.
- Output: `<name>.engine`

### INT8 (`--int8`)
- `int8=True` (post-training quantization).
- Further halves VRAM vs FP16, but costs ~4–6 mAP points.
- Requires calibration data (see below).
- Output: `<name>_int8.engine` (kept separate so it never clobbers the FP16 engine).

### INT8 calibration
INT8 export first builds a small calibration dataset: it samples representative
frames from `snapshots/` (default 300 images, grouped by event type), copies
them into `models/calib_int8/images`, writes empty label files and a minimal
`calib.yaml`, then hands that YAML to the Ultralytics INT8 calibrator.

### Workspace control — the main VRAM lever
`--workspace N` caps TensorRT's scratch buffer at **N MB per model**. Without it,
engines allocate as much as they want (weapon alone can take ~4 GB).

| `--workspace` | Effect                                   | Speed cost       |
|---------------|------------------------------------------|------------------|
| (none/default)| auto, no limit, full speed               | baseline         |
| `4096`        | safe, nearly full speed                  | ~0               |
| `2048`        | saves ~4 GB                              | ~5% slower       |
| `1024`        | 4-model VRAM ~11.5 GB → ~4.2 GB (≈64%)   | ~10–20% slower (sweet spot) |
| `512`         | saves ~9.4 GB                            | ~20–30% slower   |
| `256`         | saves ~10.5 GB                           | noticeably slower|

---

## 3. Full Conversion Procedure

Run on the **GPU box**, in the detector virtual environment (Python 3.11/3.12
with CUDA PyTorch installed — see `requirements-detector.txt`).

```powershell
# 0) Activate the detector venv and confirm the GPU is visible
.\venv-detector\Scripts\Activate.ps1
python -c "import torch; print(torch.cuda.is_available(), torch.cuda.get_device_name(0))"
#    must print:  True <your GPU name>

# 1) Export ALL active models as FP16 engines (default)
python tools/export_engines.py

# 2) Export all models, VRAM-reduced (recommended sweet spot)
python tools/export_engines.py --workspace 1024

# 3) Export ONE model only
python tools/export_engines.py yolov8s.pt --workspace 1024

# 4) INT8 engines (lowest VRAM) with a small workspace
python tools/export_engines.py --int8 --workspace 512

# 5) Rebuild engines that already exist
python tools/export_engines.py --force

# 6) Larger batch for 70+ cameras (see section 4)
python tools/export_engines.py --batch 16
```

The script prints a summary per model (`EXPORT` / `OK` / `SKIP` / `FAIL`).
Existing engines are skipped unless `--force` is given. FP16 engines are backed
up before an INT8 export and restored afterward, so one command never destroys
the other precision.

After conversion:
- FP16 engines (`<name>.engine`) are picked up automatically by the worker.
- INT8 engines (`<name>_int8.engine`) are used **only** if you set
  `DETECTOR_USE_INT8=true` in `.env`.
- **Rebuild the engines whenever the GPU, driver, TensorRT, or CUDA version
  changes.** Engines are not portable across hardware/driver changes.

---

## 4. Batch Size

Batch size appears in **two** places and the two **must agree**.

### a) Engine max batch (build time) — `--batch`
`tools/export_engines.py --batch N` sets the **maximum** batch the engine will
accept. Default is **8**. Use **16** for large deployments (70+ cameras).
The engine rejects any forward pass larger than this value.

```powershell
python tools/export_engines.py --batch 16
```

### b) Runtime batch chunk — `DETECTOR_BATCH_CHUNK`
`detector.py` batches every camera that needs a given model into **one** forward
pass, split into chunks of `DETECTOR_BATCH_CHUNK` frames (default **8**). This
chunk size:
- bounds peak VRAM (the dominant cost at scale), and
- **must be ≤ the engine's max batch** from step (a).

If you raise the engine batch, set the matching value in `.env`:

```dotenv
DETECTOR_BATCH_CHUNK=16
```

> ⚠️ **Keep them in sync.** If `DETECTOR_BATCH_CHUNK` exceeds the engine's built
> `--batch`, the engine rejects the larger batch. Re-export the engines with the
> same `--batch` whenever you raise the chunk size.

### Default (recommended for typical deployments)
| Setting                 | Value | Where                     |
|-------------------------|-------|---------------------------|
| Engine max batch        | `8`   | `export_engines.py --batch` |
| Runtime batch chunk     | `8`   | `.env DETECTOR_BATCH_CHUNK` |

### Large deployment (70+ cameras)
| Setting                 | Value | Where                     |
|-------------------------|-------|---------------------------|
| Engine max batch        | `16`  | `export_engines.py --batch 16` |
| Runtime batch chunk     | `16`  | `.env DETECTOR_BATCH_CHUNK=16` |

Other related runtime knobs (all in `.env`): `DETECTOR_FPS` (frames analysed
per second per camera, default 4), `DETECTOR_IMG_SIZE` (inference size, default
640), `DETECTOR_DEVICE` (e.g. `cuda:0`), and `DETECTOR_USE_INT8` (prefer INT8
engines).

---

## 5. Quick Reference

```text
Weights folder : ./models  (MODELS_DIR)
Load order     : INT8 engine → FP16 engine → .pt  (fallback is automatic)
Build engines  : python tools/export_engines.py [--int8] [--workspace MB] [--batch N] [--force]
Default batch  : 8   (engine --batch AND DETECTOR_BATCH_CHUNK)
Large (70+ cams): 16 (both must match)
Rebuild engines when GPU / driver / TensorRT / CUDA changes.
```

