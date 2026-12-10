"""Manifest-driven OCR processing with checkpoint/resume support."""

import json
import time
from pathlib import Path

import pandas as pd
from tqdm.auto import tqdm

from .image_preprocessing import prepare_image
from .ocr_engine import predict_image
from .text_analysis import analyze_ocr_text


REQUIRED_COLUMNS = {"image_path", "label"}


def _resolve_image_path(value, dataset_root):
    path = Path(str(value))
    if path.is_absolute():
        return path
    return Path(dataset_root) / path


def run_manifest_pipeline(
    engine,
    manifest,
    dataset_root,
    config,
    output_csv=None,
    sample_limit=None,
):
    manifest = Path(manifest)
    dataset_root = Path(dataset_root)
    output_csv = Path(output_csv or (config.output_dir / "ocr_results.csv"))
    output_csv.parent.mkdir(parents=True, exist_ok=True)

    data = pd.read_csv(manifest)
    missing = REQUIRED_COLUMNS - set(data.columns)
    if missing:
        raise ValueError(f"Manifest is missing required columns: {sorted(missing)}")

    if "language" not in data.columns:
        data["language"] = config.default_language

    if sample_limit is None:
        sample_limit = config.sample_limit
    if sample_limit is not None:
        data = data.head(int(sample_limit)).copy()

    completed = set()
    existing_rows = []
    if config.resume and output_csv.exists():
        previous = pd.read_csv(output_csv)
        if "image_path" in previous.columns:
            if config.retry_failed and "status" in previous.columns:
                completed = set(
                    previous.loc[previous["status"] == "success", "image_path"].astype(str)
                )
            else:
                completed = set(previous["image_path"].astype(str))
            existing_rows = previous.to_dict("records")

    results_by_path = {str(row.get("image_path")): row for row in existing_rows}

    for row in tqdm(data.to_dict("records"), desc="Baidu OCR"):
        relative_path = str(row["image_path"])
        if relative_path in completed:
            continue

        image_path = _resolve_image_path(relative_path, dataset_root)
        started = time.perf_counter()
        record = {
            "image_path": relative_path,
            "resolved_path": str(image_path),
            "label": str(row["label"]),
            "language": str(row.get("language", config.default_language)),
            "status": "failed",
            "error": "",
            "raw_text": "",
            "extracted_text": "",
            "detections_count": 0,
            "confidence": None,
            "elapsed_seconds": None,
            "image_width": None,
            "image_height": None,
        }

        try:
            if not image_path.exists():
                raise FileNotFoundError(f"Image not found: {image_path}")

            image, original_size = prepare_image(
                image_path,
                max_side=config.resize_max_side,
                crop_region=config.crop_region,
                above_fold_ratio=config.above_fold_ratio,
            )
            record["image_width"], record["image_height"] = original_size

            output = predict_image(engine, image, config)
            detections = output["detections"]
            extracted_text = "\n".join(
                item["text"] for item in detections if item.get("text")
            )

            record.update({
              "status": "success",
              "raw_text": output["raw_text"],
              "extracted_text": extracted_text,
              "detections_json": json.dumps(
                    detections,
                    ensure_ascii=False
                  ),
              "detections_count": len(detections),
              "elapsed_seconds": round(time.perf_counter() - started, 4),
              })
        except Exception as exc:
            record["error"] = f"{type(exc).__name__}: {exc}"
            record["elapsed_seconds"] = round(time.perf_counter() - started, 4)

        results_by_path[relative_path] = record
        pd.DataFrame(results_by_path.values()).to_csv(output_csv, index=False)

    final = pd.DataFrame(results_by_path.values())
    final.to_csv(output_csv, index=False)
    return final


def save_run_metadata(config, output_dir, extra=None):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    metadata = {
        "model_name": config.model_name,
        "revision": config.revision,
        "device": config.device,
        "torch_dtype": config.torch_dtype,
        "max_new_tokens": config.max_new_tokens,
        "base_size": config.base_size,
        "image_size": config.image_size,
        "crop_mode": config.crop_mode,
        "crop_region": config.crop_region,
        "above_fold_ratio": config.above_fold_ratio,
        "resume": config.resume,
    }
    if extra:
        metadata.update(extra)
    path = output_dir / "run_metadata.json"
    path.write_text(json.dumps(metadata, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def build_summary(results, output_dir):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    summary = (
        results.groupby(["label", "language", "status"], dropna=False)
        .size()
        .reset_index(name="image_count")
    )
    summary.to_csv(output_dir / "ocr_summary.csv", index=False)

    analysis_rows = []
    for row in results.to_dict("records"):
        indicators = analyze_ocr_text(row.get("extracted_text", ""))
        analysis_rows.append({
            "image_path": row.get("image_path"),
            "label": row.get("label"),
            "language": row.get("language"),
            **indicators,
        })
    analysis = pd.DataFrame(analysis_rows)
    analysis.to_csv(output_dir / "text_analysis.csv", index=False)
    return summary, analysis
