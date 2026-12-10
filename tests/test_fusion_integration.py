import base64
import json
import sys
import types
from pathlib import Path

import joblib
import pytest

from src.fusion import feature_extraction
from src.fusion.pipeline import FusionPipeline
from src.sandbox.jobs import predict_fusion


def test_url_extractor_matches_saved_pca_feature_schema(monkeypatch):
    pca = joblib.load(Path("models/fusion/full_pca_pipeline.joblib"))
    monkeypatch.setattr(feature_extraction, "get_domain_age", lambda host: 365)
    monkeypatch.setattr(feature_extraction, "get_dns_features", lambda host: {
        "dns_resolvable": 1,
        "num_ips": 1,
        "ttl": 300,
        "num_name_servers": 2,
    })

    features = feature_extraction.extract_url_features("https://safe.example/account")

    assert set(pca.feature_names_in_) <= set(features)


def test_fusion_uses_available_pair_when_vit_loading_fails(monkeypatch):
    models = Path("models/fusion")
    pipeline = FusionPipeline.__new__(FusionPipeline)
    pipeline.pca_pipeline = joblib.load(models / "full_pca_pipeline.joblib")
    pipeline.feature_columns = list(pipeline.pca_pipeline.feature_names_in_)
    pipeline.branch_a = joblib.load(models / "branch_a/best_model.joblib")
    pipeline.fallback_models = {
        pair: joblib.load(models / f"fusion_fallback_{pair}.joblib")
        for pair in ("ab", "ac", "bc")
    }
    metadata = json.loads((models / "fusion_metadata.json").read_text(encoding="utf-8"))
    pipeline.branch_thresholds = metadata["branch_thresholds"]
    pipeline.fallback_thresholds = metadata["pair_fusion_thresholds"]
    pipeline.engineered_by_url = None

    monkeypatch.setattr(feature_extraction, "get_domain_age", lambda host: 365)
    monkeypatch.setattr(feature_extraction, "get_dns_features", lambda host: {
        "dns_resolvable": 1,
        "num_ips": 1,
        "ttl": 300,
        "num_name_servers": 2,
    })

    def fail_branch_b(screenshot_path):
        raise RuntimeError("Branch B could not be initialized: ConnectionError")

    monkeypatch.setattr(pipeline, "predict_branch_b", fail_branch_b)
    monkeypatch.setattr(pipeline, "predict_branch_c", lambda url, screenshot_path: 0.6)
    url = "https://safe.example/account"
    result = pipeline.predict(
        url,
        screenshot_path="fixture.png",
        features=feature_extraction.extract_url_features(url),
    )

    assert result["source"] == "fusion_ac_fallback"
    assert result["prob_a"] is not None and result["prob_c"] == 0.6
    assert result["errors"]["branch_b"] == "Branch B could not be initialized: ConnectionError"


def test_optional_baidu_backend_only_patches_expected_model_source(tmp_path, monkeypatch):
    pytest.importorskip("torch")
    pytest.importorskip("transformers")
    from src.fusion.branch_c.src.baidu_ocr import ocr_engine

    source = "\n".join((
        "inputs_embeds[idx].masked_scatter_(images_seq_mask[idx].unsqueeze(-1).cuda(), images_in_this_batch)",
        'torch.autocast("cuda", dtype=torch.bfloat16)',
        "input_ids=input_ids.unsqueeze(0).cuda(),",
        "eos_token_id=tokenizer.eos_token_id,",
        "max_length=max_length,",
    ))
    (tmp_path / "modeling_unlimitedocr.py").write_text(source, encoding="utf-8")
    monkeypatch.setattr(ocr_engine, "HF_MODULES_CACHE", tmp_path)
    monkeypatch.setattr(ocr_engine, "get_cached_module_file", lambda *args, **kwargs: "modeling_unlimitedocr.py")

    _, checks = ocr_engine.prepare_baidu_model_code()

    assert all(checks.values())
    assert "max_new_tokens=max_length" in (tmp_path / "modeling_unlimitedocr.py").read_text(encoding="utf-8")


def test_optional_baidu_backend_rejects_unrecognized_model_source(tmp_path, monkeypatch):
    pytest.importorskip("torch")
    pytest.importorskip("transformers")
    from src.fusion.branch_c.src.baidu_ocr import ocr_engine

    model_file = tmp_path / "modeling_unlimitedocr.py"
    model_file.write_text("changed upstream implementation", encoding="utf-8")
    monkeypatch.setattr(ocr_engine, "HF_MODULES_CACHE", tmp_path)
    monkeypatch.setattr(ocr_engine, "get_cached_module_file", lambda *args, **kwargs: "modeling_unlimitedocr.py")

    with pytest.raises(RuntimeError, match="Expected masked_scatter source pattern"):
        ocr_engine.prepare_baidu_model_code()
    assert model_file.read_text(encoding="utf-8") == "changed upstream implementation"


def test_fusion_receives_url_features_and_sandbox_screenshot(monkeypatch):
    screenshot = b"fixture screenshot bytes"
    feature_module = types.ModuleType("src.fusion.feature_extraction")
    feature_module.extract_url_features = lambda url: {"url": url}

    class FakeFusionPipeline:
        def predict(self, url, *, screenshot_path, features):
            assert url == "https://capture.example/"
            assert Path(screenshot_path).read_bytes() == screenshot
            assert features == {"url": url}
            return {"decision": "phishing", "confidence": 0.81}

    pipeline_module = types.ModuleType("src.fusion.pipeline")
    pipeline_module.FusionPipeline = FakeFusionPipeline
    monkeypatch.setitem(sys.modules, "src.fusion.feature_extraction", feature_module)
    monkeypatch.setitem(sys.modules, "src.fusion.pipeline", pipeline_module)

    result = predict_fusion("https://capture.example/", {
        "screenshots": {"viewport": base64.b64encode(screenshot).decode("ascii")}
    })

    assert result == {
        "status": "ready",
        "decision": "phishing",
        "confidence": 0.81,
    }


def test_fusion_failure_is_reported_without_failing_the_scan(monkeypatch):
    feature_module = types.ModuleType("src.fusion.feature_extraction")
    feature_module.extract_url_features = lambda url: {}

    class FailingFusionPipeline:
        def __init__(self):
            raise RuntimeError("model unavailable")

    pipeline_module = types.ModuleType("src.fusion.pipeline")
    pipeline_module.FusionPipeline = FailingFusionPipeline
    monkeypatch.setitem(sys.modules, "src.fusion.feature_extraction", feature_module)
    monkeypatch.setitem(sys.modules, "src.fusion.pipeline", pipeline_module)

    result = predict_fusion("https://capture.example/", {})

    assert result == {
        "status": "unavailable",
        "decision": "unknown",
        "confidence": None,
        "error": "RuntimeError",
    }
