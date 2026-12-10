import hashlib
import importlib
import json
import os
from pathlib import Path
from typing import Mapping, Optional

import joblib
import numpy as np
import pandas as pd
from PIL import Image


EPS = 1e-6
ROOT_DIR = Path(__file__).resolve().parents[2]
FUSION_DIR = ROOT_DIR / "models" / "fusion"
BRANCH_A_MODEL = FUSION_DIR / "branch_a" / "best_model.joblib"
BRANCH_B_MODEL = Path(os.environ.get(
    "PHISHGUARD_VIT_WEIGHTS",
    str(FUSION_DIR / "branch_b" / "best_model.pt"),
)).expanduser().resolve()
BRANCH_C_DIR = ROOT_DIR / "src" / "fusion" / "branch_c"
FUSION_MODEL = FUSION_DIR / "fusion_model.joblib"
FUSION_METADATA = FUSION_DIR / "fusion_metadata.json"
ABC_DATA = FUSION_DIR / "fusion_test_with_probs_c.csv"


def configured_path(env_name: str, default_path: Path) -> Path:
    configured = os.environ.get(env_name)
    if configured:
        return Path(configured).expanduser().resolve()
    return default_path.resolve()


PREPROCESSOR_PIPELINE = configured_path(
    "PHISHGUARD_PCA_PIPELINE",
    FUSION_DIR / "full_pca_pipeline.joblib",
)
ENGINEERED_DATA = configured_path(
    "PHISHGUARD_ENGINEERED_DATA",
    ROOT_DIR / "data" / "processed" / "engineered_dataset.csv",
)


def to_logit(probability: float) -> float:
    probability = float(np.clip(probability, EPS, 1 - EPS))
    return float(np.log(probability / (1 - probability)))


def file_sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class FusionPipeline:
    def __init__(self) -> None:
        if not FUSION_MODEL.exists():
            raise FileNotFoundError(f"Fusion model not found: {FUSION_MODEL}")
        if not FUSION_METADATA.exists():
            raise FileNotFoundError(f"Fusion metadata not found: {FUSION_METADATA}")

        self.fusion = joblib.load(FUSION_MODEL)
        self.metadata = json.loads(FUSION_METADATA.read_text(encoding="utf-8"))
        self.threshold = float(self.metadata["threshold"])
        self.branch_thresholds = self.metadata["branch_thresholds"]
        self.branch_a = joblib.load(BRANCH_A_MODEL)
        self.pca_pipeline = joblib.load(PREPROCESSOR_PIPELINE)
        self.feature_columns = list(self.pca_pipeline.feature_names_in_)
        self.fallback_models = {
            "ab": joblib.load(FUSION_DIR / "fusion_fallback_ab.joblib"),
            "ac": joblib.load(FUSION_DIR / "fusion_fallback_ac.joblib"),
            "bc": joblib.load(FUSION_DIR / "fusion_fallback_bc.joblib"),
        }
        self.fallback_thresholds = self.metadata["pair_fusion_thresholds"]

        if ENGINEERED_DATA.exists():
            engineered = pd.read_csv(ENGINEERED_DATA)
            self.engineered_by_url = (
                engineered[["url"] + self.feature_columns]
                .drop_duplicates("url")
                .set_index("url")
            )
        else:
            self.engineered_by_url = None

        self.processor = None
        self.branch_b = None
        self.branch_b_error = None
        self.branch_c = None
        self.branch_c_error = None
        self.cached_c_by_url = {}
        self._load_cached_branch_c()

    def _load_cached_branch_c(self):
        if not ABC_DATA.is_file():
            return

        data = pd.read_csv(ABC_DATA)
        required = {"url", "screenshot_path", "prob_c"}
        if required.issubset(data.columns):
            self.cached_c_by_url = (
                data.dropna(subset=["url", "screenshot_path", "prob_c"])
                .drop_duplicates("url")
                .set_index("url")[["screenshot_path", "prob_c"]]
                .to_dict("index")
            )

    def _load_branch_c(self):
        if self.branch_c is not None:
            return self.branch_c
        if self.branch_c_error is not None:
            raise RuntimeError(self.branch_c_error)
        if not BRANCH_C_DIR.is_dir():
            raise FileNotFoundError(f"Branch C directory not found: {BRANCH_C_DIR}")

        try:
            src_package = importlib.import_module("src")
            branch_source = str(BRANCH_C_DIR / "src")
            if branch_source not in src_package.__path__:
                src_package.__path__.append(branch_source)

            import sklearn.compose._column_transformer as column_transformer

            if not hasattr(column_transformer, "_RemainderColsList"):
                # The saved sklearn 1.6 preprocessor references this helper removed in 1.9.
                class RemainderColsList(list):
                    pass

                RemainderColsList.__name__ = "_RemainderColsList"
                setattr(
                    column_transformer,
                    "_RemainderColsList",
                    RemainderColsList,
                )

            module = importlib.import_module("src.branch_c")
            self.branch_c = module.BranchC(load_ocr=True)
        except (
            AttributeError,
            ImportError,
            FileNotFoundError,
            OSError,
            RuntimeError,
            ValueError,
        ) as exc:
            self.branch_c_error = f"Branch C OCR could not be initialized: {exc}"
            raise RuntimeError(self.branch_c_error) from exc
        return self.branch_c

    def predict_branch_a(
        self,
        features: Mapping[str, float],
    ) -> float:
        missing = [name for name in self.feature_columns if name not in features]
        invalid = [
            name
            for name in self.feature_columns
            if name in features
            and features[name] is not None
            and np.isinf(float(features[name]))
        ]
        if missing or invalid:
            raise ValueError(
                f"Branch A features incomplete: missing={missing[:5]}, invalid={invalid[:5]}"
            )

        row = pd.DataFrame(
            [{name: float(features[name]) for name in self.feature_columns}]
        )
        transformed = self.pca_pipeline.transform(row)
        columns = list(self.branch_a.feature_names_in_)
        transformed = pd.DataFrame(transformed, columns=columns)
        probabilities = self.branch_a.predict_proba(transformed)
        class_index = list(self.branch_a.classes_).index(1)
        return float(probabilities[0, class_index])

    def predict_branch_b(self, screenshot_path: str) -> float:
        if not screenshot_path or not os.path.isfile(screenshot_path):
            raise FileNotFoundError(f"Screenshot not found: {screenshot_path}")

        if self.branch_b is None:
            if self.branch_b_error is not None:
                raise RuntimeError(self.branch_b_error)
            try:
                import torch
                from transformers import ViTForImageClassification, ViTImageProcessor

                self.processor = ViTImageProcessor.from_pretrained(
                    "google/vit-base-patch16-224"
                )
                self.branch_b = ViTForImageClassification.from_pretrained(
                    "google/vit-base-patch16-224-in21k",
                    num_labels=2,
                    ignore_mismatched_sizes=True,
                )
                state = torch.load(BRANCH_B_MODEL, map_location="cpu", weights_only=True)
                self.branch_b.load_state_dict(state, strict=True)
                self.branch_b.eval()
                self.torch = torch
            except Exception as exc:
                self.processor = None
                self.branch_b = None
                self.branch_b_error = f"Branch B could not be initialized: {type(exc).__name__}"
                raise RuntimeError(self.branch_b_error) from exc

        try:
            with Image.open(screenshot_path) as source:
                image = source.convert("RGB")
        except (OSError, ValueError) as exc:
            raise ValueError(f"Screenshot could not be decoded: {screenshot_path}") from exc

        inputs = self.processor(images=image, return_tensors="pt")
        with self.torch.inference_mode():
            logits = self.branch_b(**inputs).logits
            probability = self.torch.softmax(logits, dim=-1)[0, 1]
        return float(probability.item())

    def predict_branch_c(self, url: str, screenshot_path: str) -> float:
        if not screenshot_path or not os.path.isfile(screenshot_path):
            raise FileNotFoundError(f"Screenshot not found: {screenshot_path}")

        cached = self.cached_c_by_url.get(url)
        if cached:
            cached_screenshot = Path(cached["screenshot_path"])
            if not cached_screenshot.is_absolute():
                cached_screenshot = FUSION_DIR / cached_screenshot
        else:
            cached_screenshot = None

        if cached and cached_screenshot.is_file():
            if file_sha256(screenshot_path) == file_sha256(str(cached_screenshot)):
                return float(cached["prob_c"])

        model = self._load_branch_c()
        result = model.predict(screenshot_path)
        probability = float(result["phishing_probability"])
        if not np.isfinite(probability) or not 0 <= probability <= 1:
            raise ValueError(f"Branch C returned invalid probability: {probability}")
        return probability

    def resolve_features(
        self,
        url: str,
        features: Optional[Mapping[str, float]],
    ) -> Optional[pd.Series]:
        if features is not None:
            return pd.Series(features)
        if self.engineered_by_url is not None and url in self.engineered_by_url.index:
            return self.engineered_by_url.loc[url]
        return None

    @staticmethod
    def _logit_features(probabilities):
        return pd.DataFrame(
            [{
                f"logit_{name}": to_logit(probabilities[name])
                for name in ("a", "b", "c")
                if name in probabilities
            }]
        )

    def _predict_pair(self, key: str, probabilities: dict) -> float:
        model = self.fallback_models[key]
        features = self._logit_features(probabilities)
        expected = list(model.feature_names_in_)
        return float(model.predict_proba(features[expected])[0, 1])

    def predict(
        self,
        url: str,
        screenshot_path: Optional[str] = None,
        features: Optional[Mapping[str, float]] = None,
        prob_c: Optional[float] = None,
    ) -> dict:
        probabilities = {}
        errors = {}
        feature_row = self.resolve_features(url, features)

        if feature_row is not None:
            try:
                probabilities["a"] = self.predict_branch_a(feature_row.to_dict())
            except (TypeError, ValueError) as exc:
                errors["branch_a"] = str(exc)
        else:
            errors["branch_a"] = "features_unavailable"

        if prob_c is not None:
            try:
                probability_c = float(prob_c)
                if not np.isfinite(probability_c) or not 0 <= probability_c <= 1:
                    raise ValueError("Branch C probability must be between 0 and 1.")
                probabilities["c"] = probability_c
            except (TypeError, ValueError) as exc:
                errors["branch_c"] = str(exc)

        if screenshot_path:
            try:
                probabilities["b"] = self.predict_branch_b(screenshot_path)
            except (FileNotFoundError, OSError, RuntimeError, ValueError) as exc:
                errors["branch_b"] = str(exc)
            if prob_c is None:
                try:
                    probabilities["c"] = self.predict_branch_c(url, screenshot_path)
                except (
                    AttributeError,
                    FileNotFoundError,
                    ImportError,
                    KeyError,
                    OSError,
                    RuntimeError,
                    TypeError,
                    ValueError,
                ) as exc:
                    errors["branch_c"] = str(exc)
        else:
            errors["branch_b"] = "screenshot_unavailable"
            if prob_c is None:
                errors["branch_c"] = "screenshot_unavailable"

        available = set(probabilities)
        if available == {"a", "b", "c"}:
            model_features = self._logit_features(probabilities)
            probability = float(self.fusion.predict_proba(model_features)[0, 1])
            decision = "phishing" if probability >= self.threshold else "legitimate"
            source = "fusion_abc"
            reliability = "high"
            threshold = self.threshold
        elif available >= {"a", "b"}:
            pair = {key: probabilities[key] for key in ("a", "b")}
            probability = self._predict_pair("ab", pair)
            threshold = float(self.fallback_thresholds["Fusion AB"])
            decision = "phishing" if probability >= threshold else "legitimate"
            source = "fusion_ab_fallback"
            reliability = "medium"
        elif available >= {"a", "c"}:
            pair = {key: probabilities[key] for key in ("a", "c")}
            probability = self._predict_pair("ac", pair)
            threshold = float(self.fallback_thresholds["Fusion AC"])
            decision = "phishing" if probability >= threshold else "legitimate"
            source = "fusion_ac_fallback"
            reliability = "medium"
        elif available >= {"b", "c"}:
            pair = {key: probabilities[key] for key in ("b", "c")}
            probability = self._predict_pair("bc", pair)
            threshold = float(self.fallback_thresholds["Fusion BC"])
            decision = "phishing" if probability >= threshold else "legitimate"
            source = "fusion_bc_fallback"
            reliability = "medium"
        elif "b" in available:
            probability = probabilities["b"]
            threshold = float(self.branch_thresholds["Branch B"])
            decision = "phishing" if probability >= threshold else "legitimate"
            source = "branch_b_fallback"
            reliability = "medium"
        elif "c" in available:
            probability = probabilities["c"]
            threshold = float(self.branch_thresholds["Branch C"])
            decision = "phishing" if probability >= threshold else "legitimate"
            source = "branch_c_fallback"
            reliability = "low"
        elif "a" in available:
            probability = probabilities["a"]
            threshold = float(self.branch_thresholds["Branch A"])
            decision = "uncertain"
            source = "branch_a_fallback"
            reliability = "low"
        else:
            return {
                "url": url,
                "decision": "unknown",
                "confidence": None,
                "prob_a": None,
                "prob_b": None,
                "prob_c": None,
                "source": "no_available_branch",
                "fallback": "all_branches_unavailable",
                "errors": errors,
                "reliability": "none",
            }

        used = source.replace("_fallback", "").replace("fusion_", "").upper()
        return {
            "url": url,
            "decision": decision,
            "confidence": probability,
            "prob_a": probabilities.get("a"),
            "prob_b": probabilities.get("b"),
            "prob_c": probabilities.get("c"),
            "source": source,
            "fallback": None if source == "fusion_abc" else source,
            "errors": errors,
            "branches_used": used,
            "threshold": threshold,
            "reliability": reliability,
        }
