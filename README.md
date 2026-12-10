# PhishGuard AI

PhishGuard is a FastAPI-based phishing-analysis demo with a Gradio presentation interface. An analyst submits a URL in the web interface; the service captures approved public resources, replays them in a disposable, network-isolated Chromium container, and returns a report with URL, screenshot, OCR, and fused-model predictions alongside browser evidence.

## Current capabilities

- Gradio presentation interface at `/`, with URL and screenshot analysis.
- React threat explorer served by FastAPI at `/explorer/` for the detailed browser-evidence workflow.
- URL prediction using the saved URL model and engineered URL features.
- Screenshot prediction using ViT, OCR prediction using Branch C, and the trained fusion model with pairwise fallbacks when a branch is unavailable.
- DOM, interaction, JavaScript, and OCR evidence. Optional brand/CLIP models are loaded only from local files.
- A disposable browser worker built from `Dockerfile.sandbox`; the API host needs access to a local Docker daemon.
- JSON reports, screenshots, and replayable evidence retained in a local SQLite store.

The trained fusion artifacts are in `models/fusion/`; the ViT checkpoint is stored with Git LFS. Hugging Face's base ViT weights are downloaded on first use and cached locally. Branch C uses local RapidOCR by default; its pinned Baidu CUDA backend is opt-in and requires a GPU plus about 6.67 GB of Baidu model weights. The existing report still includes the independent URL-model prediction and browser-derived evidence.

## Repository layout

```text
frontend/                 React threat explorer
src/api/                  FastAPI application and endpoints
src/ui/                   Gradio presentation interface
src/sandbox/              Capture orchestration, isolated browser, analysis, and storage
src/branch_b_model/       OCR and visual-analysis helpers
src/data_collection/      Dataset collection utilities
src/feature_extraction/    URL feature extraction
src/branch_a_model/        Reserved for URL-model training code
src/fusion/               Fusion inference and Branch C OCR code
src/explainability/        Reserved for additional explainability code
models/                   Runtime URL and fusion model artifacts
data/                     Local datasets; raw and processed data are not committed
tests/                    API, model-analysis, and sandbox tests
docs/                     Architecture, project roadmap, and deployment guides
```

## Run locally

Use Python 3.12, Node.js 24, and Docker Engine with Linux containers. The API process must run on the same host as the Docker daemon (or have access to its socket) because it launches the disposable browser worker.

```bash
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell:
# .\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
# Install the trained fusion dependencies for multimodal predictions:
python -m pip install -r requirements-fusion.txt
npm --prefix frontend ci
npm --prefix frontend run build
docker buildx build --load -f Dockerfile.sandbox -t phishguard-browser:local .
```

Set a fresh access token in the server environment, then start the API:

```bash
# Linux/macOS
export PHISHGUARD_SANDBOX_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
python -m uvicorn src.api.main:app --host 127.0.0.1 --port 8000
```

In PowerShell:

```powershell
$env:PHISHGUARD_SANDBOX_TOKEN = (& python -c "import secrets; print(secrets.token_urlsafe(32))")
python -m uvicorn src.api.main:app --host 127.0.0.1 --port 8000
```

In a second terminal, set the same `PHISHGUARD_SANDBOX_TOKEN` value and start the presentation UI:

```bash
python -m src.ui.gradio_app
```

Open `http://127.0.0.1:7860/` for the Gradio presentation interface or `http://127.0.0.1:8000/explorer/` for the React threat explorer. See [the Linux VM deployment guide](docs/DEPLOYMENT_LINUX_VM.md) and [safe-browser operations guide](docs/SAFE_BROWSER.md) before exposing the demo to a network.

## Test

```bash
python -m pip install -r requirements-dev.txt
python -m pytest
```

The live Docker/browser tests are opt-in and require a working Linux-container Docker daemon.

## Configuration and data

- `PHISHGUARD_SANDBOX_TOKEN`: required bearer token; generate a unique value for each deployment and do not commit it.
- `PHISHGUARD_SANDBOX_API_URL`: optional internal API URL for the Gradio UI; defaults to `http://127.0.0.1:8000/api/sandbox`.
- `PHISHGUARD_SANDBOX_DATA`: optional path for the local SQLite evidence store; defaults to `.sandbox-data/`.
- `PHISHGUARD_DOCKER_SOCKET`: optional Docker socket path for a non-default Linux daemon.
- `PHISHGUARD_BRAND_MODELS`: optional local directory containing supported logo model files.

Do not commit `.env`, datasets, screenshots, browser captures, or unapproved trained models. Required runtime artifacts are listed in `models/`; the model pipeline expects those paths and feature definitions.

The ViT checkpoint is tracked through Git LFS. After cloning, run `git lfs pull` and ensure the VM can download the Hugging Face ViT base model on its first inference, or provision its cache in advance with `HF_HOME`.
