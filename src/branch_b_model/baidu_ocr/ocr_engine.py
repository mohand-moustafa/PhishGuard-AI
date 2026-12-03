"""Baidu Unlimited-OCR model loader, compatibility patch, and inference."""
from contextlib import redirect_stdout
from io import StringIO
import re
import shutil
from pathlib import Path
import tempfile

import torch
from PIL import Image
from transformers import AutoModel, AutoTokenizer
from huggingface_hub import snapshot_download
from transformers.dynamic_module_utils import get_cached_module_file
from transformers.utils.hub import HF_MODULES_CACHE

from .config import MODEL_NAME, MODEL_REVISION


def package_versions():
    import importlib.metadata
    packages = ("torch", "transformers", "tokenizers", "huggingface-hub")
    result = {}
    for package in packages:
        try:
            result[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            result[package] = "not installed"
    result["cuda_available"] = torch.cuda.is_available()
    if torch.cuda.is_available():
        result["gpu"] = torch.cuda.get_device_name(0)
        result["gpu_memory_gb"] = round(
            torch.cuda.get_device_properties(0).total_memory / (1024 ** 3), 2
        )
    return result


def prepare_baidu_model_code(model_name=MODEL_NAME, revision=MODEL_REVISION):
    """
    Fetch the pinned dynamic module into HF's cache and apply narrowly-scoped
    compatibility edits. This does not constitute a security audit of remote code.
    """
    relative_path = get_cached_module_file(
        model_name,
        "modeling_unlimitedocr.py",
        revision=revision,
    )
    cached_path = Path(HF_MODULES_CACHE) / relative_path
    if not cached_path.exists():
        raise FileNotFoundError(f"Transformers dynamic module not found: {cached_path}")

    source = cached_path.read_text(encoding="utf-8")

    old_scatter = (
        "inputs_embeds[idx].masked_scatter_("
        "images_seq_mask[idx].unsqueeze(-1).cuda(), images_in_this_batch)"
    )
    new_scatter = """images_in_this_batch = images_in_this_batch.to(
                        device=inputs_embeds.device,
                        dtype=inputs_embeds.dtype
                    )
                    inputs_embeds[idx].masked_scatter_(
                        images_seq_mask[idx].unsqueeze(-1).to(inputs_embeds.device),
                        images_in_this_batch
                    )"""

    if old_scatter in source:
        source = source.replace(old_scatter, new_scatter, 1)
    elif "dtype=inputs_embeds.dtype" not in source:
        raise RuntimeError(
            "Expected masked_scatter source pattern was not found. "
            "Do not load the model until this revision is reviewed."
        )

    old_autocast = 'torch.autocast("cuda", dtype=torch.bfloat16)'
    if old_autocast in source:
        source = source.replace(
            old_autocast,
            'torch.autocast("cuda", dtype=torch.float16)'
        )

    old_input_ids = "input_ids=input_ids.unsqueeze(0).cuda(),"
    if "attention_mask=torch.ones_like(input_ids)" not in source:
        source = source.replace(
            old_input_ids,
            old_input_ids
            + "\n                    attention_mask=torch.ones_like(input_ids).unsqueeze(0).cuda(),"
        )

    old_eos = "eos_token_id=tokenizer.eos_token_id,"
    if "pad_token_id=tokenizer.pad_token_id" not in source:
        source = source.replace(
            old_eos,
            old_eos + "\n                    pad_token_id=tokenizer.pad_token_id,"
        )

    old_max = "max_length=max_length,"
    if "max_new_tokens=max_length" not in source:
        source = source.replace(old_max, "max_new_tokens=max_length,")

    # Verify the exact required patterns before writing the cached module.
    checks = {
        "FP16 tensor conversion": "dtype=inputs_embeds.dtype" in source,
        "No BF16 autocast": old_autocast not in source,
        "FP16 autocast": source.count(
            'torch.autocast("cuda", dtype=torch.float16)'
        ) >= 1,
        "Attention mask": "attention_mask=torch.ones_like(input_ids)" in source,
        "Pad token": "pad_token_id=tokenizer.pad_token_id" in source,
        "max_new_tokens": "max_new_tokens=max_length" in source,
    }
    failed = [name for name, passed in checks.items() if not passed]
    if failed:
        raise RuntimeError(
            "Baidu source patch verification failed: " + ", ".join(failed)
        )

    cached_path.write_text(source, encoding="utf-8")
    return cached_path, checks


def create_ocr_engine(config=None, model_name=MODEL_NAME, revision=MODEL_REVISION):
    """Load the pinned Baidu model on CUDA in FP16."""
    if not torch.cuda.is_available():
        raise RuntimeError(
            "CUDA GPU not found. In Colab select Runtime > Change runtime type > T4 GPU."
        )

    if config is not None:
        model_name = config.model_name
        revision = config.revision
        if config.device != "cuda" or config.torch_dtype != "float16":
            raise ValueError("This loader currently expects CUDA + FP16.")

    cached_path, checks = prepare_baidu_model_code(model_name, revision)
    print("Patched dynamic module:", cached_path)
    for name, passed in checks.items():
        print(f"{'PASS' if passed else 'FAIL'} - {name}")

    tokenizer_path = snapshot_download(
        repo_id=model_name,
        revision=revision,
        allow_patterns=[
            "tokenizer*",
            "special_tokens_map.json",
            "added_tokens.json",
        ],
    )
    tokenizer = AutoTokenizer.from_pretrained(
        tokenizer_path,
        trust_remote_code=True,
        local_files_only=True,
    )

    print("Loading model weights in FP16. This download is several GB.")
    model = AutoModel.from_pretrained(
        model_name,
        revision=revision,
        trust_remote_code=True,
        use_safetensors=True,
        torch_dtype=torch.float16,
        low_cpu_mem_usage=True,
    )
    model = model.eval().cuda()

    return {
        "model": model,
        "tokenizer": tokenizer,
        "model_name": model_name,
        "revision": revision,
    }


def parse_ocr_output(raw_output):
    """Parse Baidu <|det|> blocks into normalized text detections."""
    if raw_output is None:
        return []
    if isinstance(raw_output, (list, tuple)):
        output = []
        for item in raw_output:
            output.extend(parse_ocr_output(item))
        return output
    if not isinstance(raw_output, str):
        raw_output = str(raw_output)

    pattern = re.compile(
        r"<\|det\|>\s*(.*?)\s*\[([^\]]*)\]\s*"
        r"<\|/det\|>\s*(.*?)(?=<\|det\|>|$)",
        re.DOTALL,
    )
    detections = []
    for match in pattern.finditer(raw_output):
        label = match.group(1).strip()
        coordinate_text = match.group(2).strip()
        text = match.group(3).strip()
        if not text or text == "[Non-Text]":
            continue
        try:
            coords = [int(float(value.strip())) for value in coordinate_text.split(",")]
            bbox = coords if len(coords) == 4 else None
        except (ValueError, TypeError):
            bbox = None
        detections.append({
            "text": text,
            "confidence": None,
            "bounding_box": bbox,
            "region_type": label,
        })
    return detections


def predict_image(engine, image, config=None):
    """Run document parsing on a PIL image and return raw + parsed output."""
    model = engine["model"]
    tokenizer = engine["tokenizer"]
    if config is None:
        max_new_tokens = 4096
        base_size, image_size, crop_mode = 1024, 640, True
        no_repeat_ngram_size, ngram_window = 35, 128
    else:
        max_new_tokens = config.max_new_tokens
        base_size, image_size, crop_mode = (
            config.base_size, config.image_size, config.crop_mode
        )
        no_repeat_ngram_size, ngram_window = (
            config.no_repeat_ngram_size, config.ngram_window
        )

    image = image.convert("RGB")
    with tempfile.TemporaryDirectory(prefix="baidu_unlimited_ocr_") as temp_dir:
        temp_dir = Path(temp_dir)
        image_path = temp_dir / "input.png"
        output_dir = temp_dir / "output"
        output_dir.mkdir()
        image.save(image_path)

        captured_output = StringIO()

        with torch.inference_mode():
          with redirect_stdout(captured_output):
            result = model.infer(
              tokenizer,
              prompt="<image>document parsing.",
              image_file=str(image_path),
              output_path=str(output_dir),
              base_size=base_size,
              image_size=image_size,
              crop_mode=crop_mode,
              max_length=max_new_tokens,
              no_repeat_ngram_size=no_repeat_ngram_size,
              ngram_window=ngram_window,
              save_results=True,
            )

        console_text = captured_output.getvalue()

        if isinstance(result, str) and "<|det|>" in result:
          raw_text = result
        elif "<|det|>" in console_text:
          raw_text = console_text
        elif isinstance(result, str):
          raw_text = result
        else:
          output_files = sorted(output_dir.rglob("*.md"))
          output_files += sorted(output_dir.rglob("*.txt"))
          raw_text = ""

          if output_files:
            raw_text = output_files[0].read_text(
              encoding="utf-8",
              errors="replace"
            )

    return {
        "raw_text": raw_text,
        "detections": parse_ocr_output(raw_text),
    }
