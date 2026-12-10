import io

from PIL import Image
import pytest

from src.ui import gradio_app


class FakeResponse:
    def __init__(self, payload=None, content=b""):
        self.payload = payload
        self.content = content

    def raise_for_status(self):
        pass

    def json(self):
        return self.payload


def test_analyze_url_via_api_returns_fusion_prediction_and_screenshot(monkeypatch):
    screenshot_data = io.BytesIO()
    Image.new("RGB", (2, 1), "white").save(screenshot_data, format="PNG")
    png = screenshot_data.getvalue()
    prediction = {
        "decision": "legitimate",
        "confidence": 0.1,
        "prob_a": 0.2,
        "prob_b": 0.3,
        "prob_c": 0.4,
        "source": "fusion_abc",
        "branches_used": "ABC",
        "threshold": 0.2233,
        "reliability": "high",
    }

    monkeypatch.setattr(gradio_app, "SANDBOX_TOKEN", "test-token")
    def post(url, *, json, headers, timeout):
        assert url.endswith("/analyze")
        assert headers == {"Authorization": "Bearer test-token"}
        assert json == {"url": "https://example.org"}
        assert timeout == 15
        return FakeResponse({"analysis_id": "analysis-1"})

    monkeypatch.setattr(gradio_app.requests, "post", post)
    responses = iter(
        [
            FakeResponse(
                {
                    "status": "completed",
                    "report": {
                        "fusion_prediction": prediction,
                        "screenshots": {"viewport": "/api/sandbox/screenshot/analysis-1"},
                    },
                }
            ),
            FakeResponse(content=png),
        ]
    )
    def get(url, *, headers, timeout, **kwargs):
        assert headers == {"Authorization": "Bearer test-token"}
        assert timeout == 15
        return next(responses)

    monkeypatch.setattr(gradio_app.requests, "get", get)

    result, screenshot, returned_png, status = gradio_app.analyze_url_via_api("https://example.org")

    assert result == prediction
    assert screenshot.size == (2, 1)
    assert returned_png == png
    assert status == "Sandbox capture and fusion analysis completed."


def test_analyze_url_via_api_requires_server_token(monkeypatch):
    monkeypatch.setattr(gradio_app, "SANDBOX_TOKEN", "")

    with pytest.raises(RuntimeError, match="token is not configured"):
        gradio_app.analyze_url_via_api("https://example.org")


def test_screenshot_analysis_uses_the_fusion_pipeline(monkeypatch):
    class FakePipeline:
        def predict(self, url, *, screenshot_path, features, prob_c):
            assert url == ""
            assert screenshot_path == "uploaded.png"
            assert features is None
            assert prob_c is None
            return {
                "decision": "legitimate",
                "confidence": 0.1,
                "source": "branch_b_fallback",
                "branches_used": "B",
                "threshold": 0.5,
                "reliability": "medium",
            }

    monkeypatch.setattr(gradio_app, "get_pipeline", lambda: FakePipeline())
    fusion, branches, final, screenshot, status = gradio_app.run_screenshot("uploaded.png", "")

    assert "Legitimate website" in final
    assert screenshot == "uploaded.png"
    assert status == "Using the uploaded screenshot"
