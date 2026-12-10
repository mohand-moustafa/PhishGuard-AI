"""Configuration for the Baidu Unlimited-OCR pipeline."""

from dataclasses import dataclass
from pathlib import Path
from typing import Optional
import torch

MODEL_NAME = "baidu/Unlimited-OCR"
MODEL_REVISION = "8249d20b2822a7d8a4c22c8d8c9069b5ac36bda3"

LANGUAGE_NAMES = {
    "en": "English",
    "ar": "Arabic",
    "zh": "Chinese (Simplified)",
    "ja": "Japanese",
    "ru": "Russian",
    "ko": "Korean",
    "de": "German",
    "fr": "French",
    "id": "Indonesian",
    "no": "Norwegian",
    "ro": "Romanian",
    "tr": "Turkish",
    "es": "Spanish",
    "th": "Thai",
}


@dataclass
class OCRConfig:
    output_dir: Path
    model_name: str = MODEL_NAME
    revision: str = MODEL_REVISION
    default_language: str = "en"
    device: str = "cuda" if torch.cuda.is_available() else "cpu"
    torch_dtype: str = "float16" if torch.cuda.is_available() else "float32"
    max_new_tokens: int = 4096
    base_size: int = 1024
    image_size: int = 640
    crop_mode: bool = True
    no_repeat_ngram_size: int = 35
    ngram_window: int = 128
    resize_max_side: Optional[int] = 1600
    above_fold_ratio: float = 0.40
    crop_region: str = "full"  # "full" or "above_fold"
    resume: bool = True
    retry_failed: bool = True
    sample_limit: Optional[int] = None

    def __post_init__(self):
        self.output_dir = Path(self.output_dir)
        if self.device not in {"cuda", "cpu"}:
            raise ValueError("device must be 'cuda' or 'cpu'.")
        if self.torch_dtype not in {"float16", "float32"}:
            raise ValueError("torch_dtype must be 'float16' or 'float32'.")
        if self.max_new_tokens <= 0:
            raise ValueError("max_new_tokens must be positive.")
        if self.crop_region not in {"full", "above_fold"}:
            raise ValueError("crop_region must be 'full' or 'above_fold'.")
        if not 0 < self.above_fold_ratio <= 1:
            raise ValueError("above_fold_ratio must be in (0, 1].")
        if self.resize_max_side is not None and self.resize_max_side <= 0:
            raise ValueError("resize_max_side must be positive or None.")