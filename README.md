<div align="center">

# 🛡️ PhishGuard AI

### Zero-Trust Browser Isolation & Multimodal Phishing Forensics Platform

[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white)](src/api/main.py)
[![React 19 + Vite](https://img.shields.io/badge/Explorer-React_19_+_Vite-61DAFB?logo=react&logoColor=black)](frontend/src/main.jsx)
[![Gradio UI](https://img.shields.io/badge/Demo_UI-Gradio-FF7C00)](src/ui/gradio_app.py)
[![Docker Isolated](https://img.shields.io/badge/Sandbox-Docker_%7C_Seccomp_%7C_Cgroups_v2-2496ED?logo=docker&logoColor=white)](Dockerfile.sandbox)
[![DEPI Track](https://img.shields.io/badge/DEPI-AI_%26_Data_Science_(Microsoft_ML)-0078D4)](#team)

*Detonate, inspect, and explain evasive phishing websites inside an air-gapped Linux container — fusing URL ML + TreeSHAP, Vision Transformer screenshots, OCR text classification, and interactive DOM forensics.*

</div>

---

## 📌 Overview & Problem Statement

Modern phishing campaigns routinely evade static URL blacklists and naive HTML scrapers using **client-side cloaking** and **host-targeted attacks**:

1. **Delayed DOM Cloaking:** Phishing login forms or overlays render 1–3 seconds after page load via asynchronous timers.
2. **Transparent Clickjacking Overlays:** Low-opacity (`effective_opacity <= 0.1`) elements with elevated `z-index` sit over visible controls to intercept clicks.
3. **Dynamic Form-Action Hijacking & DOM Clobbering:** Click handlers rewrite `form.action` dynamically at submit time or craft inputs like `<input name="type">` to break naive DOM parsers.
4. **Host & Scanner Compromise Risks:** Opening untrusted URLs inside a network-connected browser exposes the scanner host to **SSRF**, **DNS rebinding**, cloud metadata probing (`169.254.169.254`), and drive-by payloads.

**PhishGuard AI** solves both detection and containment in a single platform by decoupling **network acquisition** from **untrusted code execution**, then fusing three independent AI branches with deterministic browser forensics.

---

## 🏗️ End-to-End System Architecture

```mermaid
flowchart TD
    User["Analyst / Client (Explorer UI, Gradio Demo, REST API)"] -->|"POST /api/sandbox/analyze + Bearer Auth"| Boundary["ASGI SandboxBoundary (src/api/main.py)"]
    Boundary -->|"Validate URL & Enqueue Job"| Broker["Phase 1: Host HTTP Airlock (isolation_capture.py)"]
    Broker -->|"SSRF Filter + Socket IP Pinning + Same-Origin Static GET"| Internet["Public Web"]
    Broker -->|"Canonical Base64 Bundle via STDIN (<= 24 MiB)"| Container["Phase 2: Air-Gapped Safe Container (--network=none)"]

    subgraph Sandbox["Disposable Linux Container (phishguard-browser:local)"]
        Verify["verify_runtime(): UID 65532, RO RootFS, Seccomp, Cgroups v2"] --> Chromium["Headless Chromium (chromium_sandbox=True)"]
        Chromium --> Inspector["Early/Late Checkpoints + 8x6 Hit-Tests + Safe Probes"]
    end

    Container -->|"Evidence JSON + PNGs via STDOUT (<= 16 MiB)"| Engine["Phase 3: Multimodal AI & Forensic Correlation"]

    subgraph AI["AI & Correlation Layer"]
        BranchA["Branch A: URL Features + PCA + LR/XGBoost + TreeSHAP"]
        BranchB["Branch B: ViT Vision Classifier (vit-base-patch16-224)"]
        BranchC["Branch C: OCR Text Analysis + XGBoost"]
        Vision["RapidOCR + Optional YOLOv8/CLIP + Tree-sitter JS AST"]
        Fusion["Tri-Modal Logit Fusion + Attack Sequence Builder"]
        BranchA --> Fusion
        BranchB --> Fusion
        BranchC --> Fusion
        Vision --> Fusion
    end

    Engine --> Store["SQLite WAL EvidenceStore + SHA-256 Behavior Fingerprint"]
    Store --> Explorer["Interactive Threat Explorer (/explorer/) & Gradio UI"]
```

---

## 🛡️ Safe Container: Six Defense-in-Depth Isolation Layers

Every untrusted URL passes through six independent isolation barriers enforced across host, kernel, browser, and storage boundaries:

| Layer | Component | Enforced Security Controls |
| :--- | :--- | :--- |
| **1. API & ASGI Boundary** | [`src/api/main.py`](src/api/main.py) | `SandboxBoundary` verifies `Authorization: Bearer <token>` via constant-time `hmac.compare_digest` **before** buffering request bytes, caps `POST` uploads at `8192` bytes (including chunked requests), enforces strict schema validation (`extra="forbid"`), and injects `DENY`, `nosniff`, `no-store`, `no-referrer`, and restrictive `Content-Security-Policy` headers. |
| **2. Host HTTP Airlock (Anti-SSRF)** | [`src/sandbox/isolation_capture.py`](src/sandbox/isolation_capture.py) | Permits HTTP/HTTPS (`80`/`443`) only; rejects credentials, local suffixes, RFC 1918, loopback, CGNAT (`100.64.0.0/10`), link-local/metadata (`169.254.0.0/16`), Azure Wireserver (`168.63.129.16/32`), IPv6 transition ranges, and `PHISHGUARD_DENY_CIDRS`. Resolves DNS once and opens raw TCP sockets pinned directly to the verified numeric IP (`getpeername()` verified), declining redirects (`max 5` on root, `0` on subresources), cross-origin assets, attachments, and compressed streams (`Accept-Encoding: identity`). |
| **3. Container & Kernel Sandbox** | [`src/sandbox/isolation.py`](src/sandbox/isolation.py) & [`isolation_seccomp.json`](src/sandbox/isolation_seccomp.json) | Launches ephemeral `--rm --pull=never` Linux containers with `--network=none`, `--read-only`, `--tmpfs /tmp:noexec,nosuid,nodev,size=160m`, `--user 65532:65532`, `--cap-drop=ALL`, `--security-opt no-new-privileges=true`, custom Seccomp BPF filter, private IPC/cgroup namespaces, `--cpus=1.0`, `--memory=768m` (`0` swap), `--pids-limit=160`, `--shm-size=128m`, and optional gVisor (`PHISHGUARD_SANDBOX_RUNTIME=runsc`). |
| **4. Fail-Closed Kernel Self-Check** | [`src/sandbox/worker.py`](src/sandbox/worker.py) | Before reading any untrusted payload, `verify_runtime()` inspects `/proc/self/status`, `/proc/self/mountinfo`, `/sys/class/net`, `statvfs`, and `/sys/fs/cgroup`. Exits immediately with code **`78`** if non-loopback interfaces, capabilities, sockets, writable `/` or `/app` mounts, or unbounded cgroup quotas appear. Enforces `146s` container / `150s` host execution limits (`24 MiB` stdin / `16 MiB` stdout caps). |
| **5. Offline Browser Runtime Wall** | [`src/sandbox/browser.py`](src/sandbox/browser.py) | Preserves Chromium's internal sandbox (`chromium_sandbox=True`) with `--host-resolver-rules=MAP * ~NOTFOUND`, disables QUIC/WebRTC UDP, blocks service workers and permissions, fulfills requests strictly from memory via `context.route("**/*", self.route)`, aborts external fetches/WebSockets/downloads, and runs each interactive probe (`MAX_ACTIONS = 4`) inside a fresh `BrowserContext`. |
| **6. Evidence & Replay Integrity** | [`src/sandbox/store.py`](src/sandbox/store.py) & [`isolation.py`](src/sandbox/isolation.py) | Validates capture schemas, MIME types, Base64 payloads, and PNG dimensions (`encode_replay_bundle()` / PIL checks), deduplicates repeated frames, enforces job admission quotas (`6/min`, `8` queued, `2` concurrent, `8 MiB` report / `24 MiB` image limits), and verifies Docker image ID + bundle SHA-256 on offline `replay_capture()`. |

### Capture & Resource Discovery Budgets (`isolation_capture.py` / `isolation.py`)
- **Initial Static Acquisition:** Same-origin GET policy (`RESOURCE_LIMIT = 6 MiB`, `BUNDLE_LIMIT = 16 MiB`, `TRANSFER_LIMIT = 24 MiB`, `MAX_ASSETS = 48`, `CAPTURE_TIMEOUT = 50s`, `10s` socket timeout).
- **Iterative Offline Discovery:** Runs offline `javascript-analysis` passes to detect lazy-loaded same-origin assets before executing `analyze`, passing validated candidates back through the Phase 1 broker (`MAX_SUPPLEMENT_ROUNDS = 2`, `MAX_SUPPLEMENT_CANDIDATES = 12`, `SUPPLEMENT_TIMEOUT = 12s`).

---

## 🧠 Multimodal AI, Thresholds & Forensic Correlation

PhishGuard AI fuses URL analysis, Vision Transformer image classification, OCR text modeling, and browser behavioral correlation:

| Component | Pipeline / Model | Decision Threshold & Metrics | Source |
| :--- | :--- | :--- | :--- |
| **Branch A (URL ML + TreeSHAP)** | Extracted URL features ➔ 25-component PCA (`PC01..PC25`) ➔ Logistic Regression + Residual XGBoost + TreeSHAP attribution | **Threshold `0.45`** (`> 0.45` = `phishing`) <br> Test ROC-AUC: `0.9916` · Recall: `97.06%` · Acc: `94.31%` | [`analysis_model.py`](src/sandbox/analysis_model.py), [`xgboost_info.json`](models/xgboost/xgboost_info.json) |
| **Branch B (Visual ViT)** | Fine-tuned Vision Transformer (`google/vit-base-patch16-224`) scoring sandbox viewport PNGs | **Branch Threshold `0.50`** | [`pipeline.py`](src/fusion/pipeline.py), [`fusion_metadata.json`](models/fusion/fusion_metadata.json) |
| **Branch C (OCR + XGBoost)** | Screenshot text extraction (`RapidOCR` default; optional `Baidu CUDA` OCR) + feature classifier | **Branch Threshold `0.35`** | [`src/branch_b_model/`](src/branch_b_model/), [`threshold.json`](src/fusion/branch_c/src/models/threshold.json) |
| **Tri-Modal Logit Fusion** | Stacked logistic meta-classifier combining `(logit_a, logit_b, logit_c)` + pairwise fallbacks (`AB`, `AC`, `BC`) | **Decision Threshold `0.2233`** (95% target recall, Brier `0.0455`; pairs: `AB=0.2373`, `AC=0.1056`, `BC=0.1477`) | [`pipeline.py`](src/fusion/pipeline.py), [`gradio_app.py`](src/ui/gradio_app.py) |
| **Vision & DOM Overlap** | `RapidOCR` (`score >= 0.55`), optional `YOLOv8` logo detector (`conf >= 0.65`, `NMS=0.45`) & `CLIP` check (`>= 0.85`), pixel-to-DOM `_overlap >= 0.65` | Hidden opacity `<= 0.1`, visual mismatch `contrast >= 24`, tiny targets `< 4px` | [`analysis_vision.py`](src/sandbox/analysis_vision.py), [`browser.py`](src/sandbox/browser.py) |
| **Behavioral Risk Scoring** | Four `0–100` forensic dimensions (`interaction_risk`, `javascript_risk`, `visual_deception`, `credential_theft_risk`) + `overall_website_risk = max(...)` | `>= 85` `critical` · `>= 65` `high` · `>= 35` `medium` · `>= 10` `low` · `< 10` `informational` | [`analysis.py`](src/sandbox/analysis.py) |

---

## 🔍 Visual Forensics & Threat Explorer

Inside the offline container, PhishGuard executes **early vs. late passive checkpoints**, samples an **`8x6` viewport pointer grid** across light DOM and open shadow roots, inspects dynamic scripts via **Tree-sitter AST**, runs synthetic form submission probes (`analyst@example.invalid` / `PhishGuardTest...`), builds multi-stage **Attack Sequences**, and computes **5-group SHA-256 Behavior Profiles**.

<div align="center">

| Interactive Threat Explorer UI | Annotated DOM Trap & Sequence Reconstruction |
| :---: | :---: |
| ![Interactive Threat Explorer](reports/local-sandbox-example/evolution/explorer.png) | ![Annotated Overlay Inspection](reports/local-sandbox-example/annotated.png) |

![Attack Sequence Timeline](reports/local-sandbox-example/evolution/sequence.png)

</div>

---

## 🖥️ User Interfaces & REST API

### 1. Interactive Threat Explorer (`/explorer/`)
React 19 + Vite forensic workspace served directly by FastAPI with `Original`, `Annotated`, `DOM overlay`, `Click receivers`, `JavaScript`, and `Network` views, severity filters, reconstructed attack sequences, full-page stitched captures, and one-click offline `Replay`.

### 2. Multimodal Presentation GUI (`src/ui/gradio_app.py`)
Gradio presentation interface supporting **Analyze by URL** (captured live through the isolated Docker sandbox) and **Analyze by Screenshot**, visualizing individual Branch A / B / C probabilities alongside the calibrated Fusion verdict (`threshold 0.2233`).

### 3. Sandbox REST Endpoints (`/api/sandbox`)
All endpoints under `/api/sandbox/*` require `Authorization: Bearer <PHISHGUARD_SANDBOX_TOKEN>`:

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `POST` | `/api/sandbox/analyze` | Queues full isolated assessment (`202 Accepted` + `analysis_id` + `Location`) |
| `POST` | `/api/sandbox/interaction-scan` | Queues full assessment under `interaction-scan` mode |
| `POST` | `/api/sandbox/javascript-analysis` | Executes passive capture, AST inspection, and dual checkpoints without click probes |
| `POST` | `/api/sandbox/replay/{analysis_id}` | Deterministic offline replay from SQLite after bundle SHA-256 & image verification |
| `GET` | `/api/sandbox/report/{analysis_id}` | Returns job state (`queued`, `running`, `completed`, `failed`, `timed_out`) & JSON report |
| `GET` | `/api/sandbox/screenshot/{analysis_id}?view=<name>` | Streams validated PNG (`viewport`, `annotated`, `full_page`, `initial`, `action-N-before/after`) |
| `GET` | `/api/sandbox/interaction-map/{analysis_id}` | Viewport dimensions, regions, hit-test coordinates, and interactive action outcomes |
| `GET` | `/api/sandbox/behavior-trace/{analysis_id}` | Runtime JavaScript instrumentation hooks & CDP observations |
| `GET` | `/api/sandbox/network-trace/{analysis_id}` | Combined broker capture log & blocked browser requests |

---

## 🚀 Quickstart

### Local Sandbox & Interactive Threat Explorer (Windows PowerShell)

```powershell
# 1. Create Python 3.12 virtual environment & install sandbox/API dependencies
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 2. Build Interactive Threat Explorer frontend bundle
npm.cmd --prefix frontend ci --no-audit --no-fund
npm.cmd --prefix frontend run build

# 3. Build offline Chromium sandbox image (Docker Desktop Linux backend)
docker --host npipe:////./pipe/docker_engine buildx build --builder default --load -f Dockerfile.sandbox -t phishguard-browser:local .

# 4. Start API & Explorer locally (replace with a strong random token in production)
$env:PHISHGUARD_SANDBOX_TOKEN = "phishguard-safe-container-token-2026"
.\.venv\Scripts\python.exe -m uvicorn src.api.main:app --host 127.0.0.1 --port 8000
# Open http://127.0.0.1:8000/explorer/
```

### Multimodal Gradio Presentation Interface

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-fusion.txt
.\.venv\Scripts\python.exe -m src.ui.gradio_app
# Open http://127.0.0.1:7860
```

### Running Tests

```powershell
# Sandbox, API, adversarial security, behavior profiling & fusion core tests:
# Latest observed run: 281 passed, 23 skipped (environment-gated browser/explorer & offline HF tests)
.\.venv\Scripts\python.exe -m pytest --ignore=tests/test_gradio_app.py -q tests
```

> **Note:** `tests/test_gradio_app.py` requires `gradio` from the presentation environment (`requirements-fusion.txt`). Live browser/explorer test suites unlock automatically when Playwright and the built `phishguard-browser:local` Docker daemon are enabled.

### Linux / Azure VM Production Deployment
Because [`isolation.py`](src/sandbox/isolation.py) orchestrates ephemeral `--network=none` containers dynamically via Docker socket with custom Seccomp BPF and cgroup v2 (`verify_runtime()`), deploy on a dedicated **Linux VM (`Ubuntu 24.04 LTS`, `>= 8 GiB RAM`)** with systemd services and Caddy TLS termination rather than restricted PaaS container hosts:
- [`docs/DEPLOYMENT_LINUX_VM.md`](docs/DEPLOYMENT_LINUX_VM.md) — Complete Ubuntu / Azure VM setup, systemd & Caddy HTTPS guide
- [`deploy/phishguard-gradio.service`](deploy/phishguard-gradio.service) — Loopback systemd unit for the Gradio presentation service

---

## 📁 Repository Structure

```text
PhishGuard-AI/
├── Dockerfile.sandbox                 # Pinned Playwright/Chromium Linux sandbox image
├── README.md                          # Platform overview & architecture (this file)
├── deploy/phishguard-gradio.service   # Systemd unit for loopback Gradio presentation service
├── docs/
│   ├── DEPLOYMENT_LINUX_VM.md         # Linux / Azure VM deployment & Caddy TLS guide
│   ├── SAFE_BROWSER.md                # Sandbox CLI, API & Interactive Threat Explorer guide
│   ├── SANDBOX_EVOLUTION.md           # Temporal inspection, attack sequences & profiling specs
│   └── PROJECT_PLAN.md                # Multi-phase project roadmap
├── frontend/                          # React 19 + Vite Interactive Threat Explorer
├── models/                            # PCA, LR/XGBoost, ViT, OCR & Calibrated Fusion weights
├── reports/local-sandbox-example/     # Verified baseline & evolution sample artifacts
├── src/
│   ├── api/main.py                    # FastAPI app + ASGI SandboxBoundary security layer
│   ├── branch_b_model/                # Visual OCR engine, preprocessing & text keyword rules
│   ├── data_collection/               # OpenPhish/Tranco URL crawlers & verifiers
│   ├── feature_extraction/            # URL & lexical feature extractors
│   ├── fusion/                        # Tri-modal FusionPipeline & fallback orchestrator
│   ├── sandbox/                       # Airlock capture, Docker isolation, worker, JS/vision/store
│   └── ui/gradio_app.py               # Multimodal Gradio presentation GUI
└── tests/                             # Automated security, adversarial, runtime, API & fusion tests
```

---

## 👥 Team

Built as a graduation project for **Egypt Digital Pioneers Initiative (DEPI)** — *AI & Data Science Track (Microsoft Machine Learning Engineer Specialization)*.

| Team Member | Program / Track |
| :--- | :--- |
| **Mohand Moustafa** | DEPI — AI & Data Science (Microsoft ML Engineer) |
| **Mohamed Walid** | DEPI — AI & Data Science (Microsoft ML Engineer) |
| **Noureldin Mahmoud** | DEPI — AI & Data Science (Microsoft ML Engineer) |
| **Mahmoud Didamon** | DEPI — AI & Data Science (Microsoft ML Engineer) |
| **Sama Tarek** | DEPI — AI & Data Science (Microsoft ML Engineer) |
| **Martina Safwat** | DEPI — AI & Data Science (Microsoft ML Engineer) |

*See [`docs/PROJECT_PLAN.md`](docs/PROJECT_PLAN.md) for engineering track breakdown and project phases.*

---

## 📄 License

Academic Graduation Project — Egypt Digital Pioneers Initiative (DEPI).
