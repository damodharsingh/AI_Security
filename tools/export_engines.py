#!/usr/bin/env python
# =========================================================================
# TensorRT engine exporter for the AI Security detection worker.
# =========================================================================
# Converts YOLO .pt weights -> TensorRT .engine (FP16 or INT8).
# The detector loads the .engine instead of .pt for faster inference and
# lower VRAM. See "How GPU load is kept low" in detector.py.
#
# TWO PRECISION MODES
#   FP16 (default):  half=True.  ~2-4x faster than .pt, ~halves VRAM.
#   INT8 (--int8):   quantize=8. Further halves VRAM vs FP16, but costs
#                    4-6 mAP points (post-training quantization).
#
# WORKSPACE CONTROL  ← the key VRAM reduction lever
#   --workspace N    Cap TensorRT's scratch buffer at N MB per model.
#                    Without this the engines grab as much as they want
#                    (weapon alone takes 4 GB). Setting 1024 reduces
#                    total 4-model VRAM from ~11.5 GB to ~4.2 GB (64%).
#                    Tradeoff: TensorRT picks slightly slower kernels;
#                    expect ~10-20% higher latency.
#
#   Recommended values:
#     --workspace 4096  safe, nearly full speed  (saves ~0 MB -- same as default)
#     --workspace 2048  saves ~4 GB, ~5% slower
#     --workspace 1024  saves ~7.4 GB, ~10-20% slower  ← sweet spot
#     --workspace 512   saves ~9.4 GB, ~20-30% slower
#     --workspace 256   saves ~10.5 GB, noticeably slower
#
# INT8 CALIBRATION (INT8 only)
#   Collects representative frames from snapshots/, builds a minimal
#   YOLO dataset YAML, and passes it to Ultralytics' INT8 calibrator.
#
# IMPORTANT: Engines are pinned to the GPU/TensorRT/CUDA they were built
#   on. Rebuild whenever hardware, driver, TensorRT, or CUDA changes.
#   detector.py falls back to .pt transparently if an engine fails to
#   load, so a stale engine never kills detection.
#
# Usage:
#   python tools/export_engines.py                              # all models, FP16
#   python tools/export_engines.py --workspace 1024            # 64% VRAM reduction
#   python tools/export_engines.py yolov8s.pt --workspace 1024 # one model
#   python tools/export_engines.py --int8 --workspace 512      # INT8 + small workspace
#   python tools/export_engines.py --force                     # rebuild existing
#   python tools/export_engines.py --batch 16                  # for 70+ cameras
# =========================================================================

import argparse
import os
import random
import shutil
import sys
import time

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

try:
    sys.path.insert(0, BASE_DIR)
    import detector as _det
    MODELS_DIR = _det.MODELS_DIR
    _seen = set()
    ACTIVE_MODELS = []
    for _v in _det.MODEL_FILES.values():
        if _v and _v.endswith(".pt") and _v not in _seen:
            _seen.add(_v)
            ACTIVE_MODELS.append(_v)
except Exception as _imp_err:
    MODELS_DIR = os.path.join(BASE_DIR, "models")
    ACTIVE_MODELS = ["yolov8s.pt", "ppe.pt", "fire.pt", "weapon.pt",
                     "accident.pt", "yolo11m-pose.pt"]
    print(f"NOTE: could not import detector ({_imp_err}); using hardcoded list.")


def engine_path_for(pt_path):
    return os.path.splitext(pt_path)[0] + ".engine"


def int8_engine_path_for(pt_path):
    return os.path.splitext(pt_path)[0] + "_int8.engine"


# ==========================================================
# CALIBRATION DATA (INT8 only)
# ==========================================================

def prepare_calib_data(max_images=300, calib_dir=None):
    snapshots_dir = os.path.join(BASE_DIR, "snapshots")
    calib_dir = calib_dir or os.path.join(MODELS_DIR, "calib_int8")
    images_dir = os.path.join(calib_dir, "images")
    labels_dir = os.path.join(calib_dir, "labels")

    candidates = []
    if os.path.isdir(snapshots_dir):
        for f in os.listdir(snapshots_dir):
            if f.lower().endswith((".jpg", ".jpeg", ".png")):
                candidates.append(os.path.join(snapshots_dir, f))

    if not candidates:
        print("  WARNING: no calibration images found in snapshots/.")
        return None

    groups = {}
    for p in candidates:
        name = os.path.basename(p)
        prefix = name.split("-")[0] if "-" in name else "other"
        groups.setdefault(prefix, []).append(p)

    selected = []
    per_group = max(1, max_images // max(1, len(groups)))
    for prefix, items in sorted(groups.items()):
        random.seed(42)
        random.shuffle(items)
        selected.extend(items[:per_group])
    random.seed(42)
    random.shuffle(selected)
    selected = selected[:max_images]

    print(f"  CALIB  {len(selected)} images from {len(groups)} event types")

    if os.path.isdir(calib_dir):
        shutil.rmtree(calib_dir)
    os.makedirs(images_dir, exist_ok=True)
    os.makedirs(labels_dir, exist_ok=True)

    for i, src in enumerate(selected):
        ext = os.path.splitext(src)[1]
        shutil.copy2(src, os.path.join(images_dir, f"calib_{i:05d}{ext}"))
        open(os.path.join(labels_dir, f"calib_{i:05d}.txt"), "w").close()

    yaml_path = os.path.join(calib_dir, "calib.yaml")
    calib_dir_fwd = calib_dir.replace("\\", "/")
    with open(yaml_path, "w") as f:
        f.write(f"path: {calib_dir_fwd}\ntrain: images\nval: images\n"
                f"names:\n  0: background\n")

    print(f"  CALIB  dataset ready: {calib_dir}")
    return yaml_path


# ==========================================================
# EXPORT ONE MODEL
# ==========================================================

def export_one(pt_name, force=False, imgsz=640, device=0, batch=8,
               int8=False, calib_yaml=None, workspace_mb=None):
    """Export one .pt -> .engine.

    workspace_mb: TensorRT workspace size in MB. None = no limit (default).
        Controls how much scratch memory TensorRT uses per model.
        Lower = less VRAM at idle/load time, slightly slower inference.
        int8: saves as <name>_int8.engine beside the FP16 .engine.
    """
    from ultralytics import YOLO

    pt_path = pt_name if os.path.isabs(pt_name) else os.path.join(MODELS_DIR, pt_name)
    if not os.path.exists(pt_path):
        print(f"  SKIP  {pt_name}: .pt not found at {pt_path}")
        return False

    eng_path = int8_engine_path_for(pt_path) if int8 else engine_path_for(pt_path)
    precision_label = "INT8" if int8 else "FP16"
    ws_label = f"workspace={workspace_mb}MB" if workspace_mb else "workspace=auto"

    if os.path.exists(eng_path) and not force:
        size = os.path.getsize(eng_path) / 1e6
        print(f"  SKIP  {os.path.basename(eng_path)} exists ({size:.1f} MB) "
              f"-- use --force to rebuild")
        return True

    print(f"  EXPORT {pt_name} -> {os.path.basename(eng_path)}  "
          f"({precision_label}, imgsz={imgsz}, batch={batch}, {ws_label})")

    # Back up FP16 engine before INT8 export (Ultralytics writes to same path).
    fp16_backup = None
    if int8:
        fp16_eng = engine_path_for(pt_path)
        if os.path.exists(fp16_eng):
            fp16_backup = fp16_eng + ".bak"
            shutil.copy2(fp16_eng, fp16_backup)

    t0 = time.time()
    try:
        model = YOLO(pt_path)

        if int8:
            export_kwargs = dict(format="engine", int8=True, imgsz=imgsz,
                                 dynamic=True, device=device, batch=batch)
            if calib_yaml:
                export_kwargs["data"] = calib_yaml
                export_kwargs["fraction"] = 1.0
            if workspace_mb:
                export_kwargs["workspace"] = workspace_mb / 1024.0  # API uses GB
            out = model.export(**export_kwargs)
        else:
            export_kwargs = dict(format="engine", half=True, imgsz=imgsz,
                                 dynamic=True, device=device, batch=batch)
            if workspace_mb:
                export_kwargs["workspace"] = workspace_mb / 1024.0  # API uses GB
            out = model.export(**export_kwargs)

    except Exception as exc:
        print(f"  FAIL  {pt_name}: {exc}")
        if fp16_backup and os.path.exists(fp16_backup):
            shutil.move(fp16_backup, engine_path_for(pt_path))
        return False

    dt = time.time() - t0
    if not (out and os.path.exists(str(out))):
        print(f"  FAIL  {pt_name}: export returned no file ({dt:.1f}s)")
        if fp16_backup and os.path.exists(fp16_backup):
            shutil.move(fp16_backup, engine_path_for(pt_path))
        return False

    # Rename INT8 engine to <stem>_int8.engine so it doesn't clobber FP16.
    if int8:
        default_eng = engine_path_for(pt_path)
        target_eng = int8_engine_path_for(pt_path)
        if os.path.abspath(str(out)) != os.path.abspath(target_eng):
            if os.path.exists(target_eng):
                os.remove(target_eng)
            src = str(out)
            if os.path.abspath(src) != os.path.abspath(default_eng) \
                    and os.path.exists(default_eng):
                shutil.move(src, target_eng)
            elif os.path.exists(default_eng):
                shutil.move(default_eng, target_eng)
            out = target_eng

    # Restore FP16 engine backed up before INT8 export.
    if fp16_backup and os.path.exists(fp16_backup):
        shutil.move(fp16_backup, engine_path_for(pt_path))

    size = os.path.getsize(str(out)) / 1e6
    print(f"  OK    {os.path.basename(str(out))} in {dt:.1f}s ({size:.1f} MB)")
    return True


# ==========================================================
# MAIN
# ==========================================================

def main():
    ap = argparse.ArgumentParser(
        description="Export YOLO .pt -> TensorRT .engine (FP16 or INT8)")
    ap.add_argument("models", nargs="*",
                    help="specific .pt filenames; default = all active models")
    ap.add_argument("--force", action="store_true",
                    help="rebuild even if the .engine already exists")
    ap.add_argument("--imgsz", type=int, default=640,
                    help="inference image size (default 640)")
    ap.add_argument("--device", default="0",
                    help="GPU device (default 0)")
    ap.add_argument("--batch", type=int, default=8,
                    help="engine MAX batch size (default 8; use 16 for 70+ cameras)")
    ap.add_argument("--workspace", type=int, default=None,
                    help="TensorRT workspace size in MB per model. "
                         "No limit by default (TensorRT auto-allocates). "
                         "1024 reduces 4-model VRAM from ~11.5 GB to ~4.2 GB "
                         "with ~10-20%% latency cost. 2048 saves ~4 GB, ~5%% slower.")
    ap.add_argument("--int8", action="store_true",
                    help="export INT8 engines (saved as <name>_int8.engine). "
                         "Further halves VRAM vs FP16 but costs ~4-6 mAP points.")
    ap.add_argument("--calib-dir", default=None,
                    help="custom calibration image directory (INT8 only)")
    ap.add_argument("--calib-images", type=int, default=300,
                    help="calibration images to collect from snapshots/ (default 300)")
    args = ap.parse_args()

    targets = args.models or ACTIVE_MODELS
    ws_label = f"{args.workspace} MB" if args.workspace else "auto (no limit)"
    print(f"TensorRT engine export")
    print(f"  MODELS_DIR = {MODELS_DIR}")
    print(f"  models     = {targets}")
    print(f"  precision  = {'INT8' if args.int8 else 'FP16'}")
    print(f"  batch      = {args.batch}")
    print(f"  workspace  = {ws_label}")
    print(f"  imgsz      = {args.imgsz}")
    print("-" * 60)

    try:
        import torch
        if not torch.cuda.is_available():
            print("ABORT: no CUDA GPU visible.")
            sys.exit(1)
        print(f"  GPU: {torch.cuda.get_device_name(0)}  "
              f"(CUDA {torch.version.cuda})")
    except Exception as exc:
        print(f"ABORT: could not confirm CUDA ({exc})")
        sys.exit(1)
    print("-" * 60)

    # INT8 calibration data.
    calib_yaml = None
    if args.int8:
        print("Preparing INT8 calibration data...")
        calib_yaml = prepare_calib_data(max_images=args.calib_images,
                                         calib_dir=args.calib_dir)
        print("-" * 60)

    device = int(args.device) if str(args.device).isdigit() else args.device
    ok = 0
    for name in targets:
        if export_one(name, force=args.force, imgsz=args.imgsz, device=device,
                      batch=args.batch, int8=args.int8, calib_yaml=calib_yaml,
                      workspace_mb=args.workspace):
            ok += 1

    print("-" * 60)
    print(f"Done: {ok}/{len(targets)} engines ready.")
    if ok < len(targets):
        print("Failed models fall back to .pt (still works, just slower).")
    if args.workspace:
        print(f"\nEngines built with workspace={args.workspace} MB.")
        print("Set DETECTOR_BATCH_CHUNK to match --batch if you changed it.")
    if args.batch != 8:
        print(f"\nEngines built with batch={args.batch}.")
        print(f"Set DETECTOR_BATCH_CHUNK={args.batch} in .env.")
    print("Rebuild on this exact box if GPU/driver/TensorRT/CUDA changes.")


if __name__ == "__main__":
    main()
