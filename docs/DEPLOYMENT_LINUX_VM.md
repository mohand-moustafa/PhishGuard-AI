# Linux VM deployment for the live demo

This deployment runs FastAPI and the Gradio presentation interface on the VM host and launches the browser worker as a disposable Docker container on the same Docker daemon. Do not put the API in a container with `/var/run/docker.sock` mounted: access to a rootful Docker socket is effectively host-administrator access.

## VM requirements

- A dedicated Ubuntu/Linux VM with Python 3.12, Node.js 24, and Docker Engine using Linux containers and cgroup v2.
- At least 8 GiB RAM is recommended for the API, per-job model loading, and the worker's 768 MiB container limit. The ViT checkpoint and Hugging Face base model also need local disk space.
- The API process must be able to access the Docker daemon and the VM must allow outbound HTTPS to public sites that the capture policy accepts.
- Use a dedicated demo VM. The account with Docker access has host-level privileges; do not share that account with unrelated services.

## Build and start

Run these commands from the repository root on the VM:

```bash
git pull --ff-only
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install -r requirements-fusion.txt
git lfs pull
npm --prefix frontend ci
npm --prefix frontend run build
docker buildx build --load -f Dockerfile.sandbox -t phishguard-browser:local .
```

Create a deployment-owned environment file outside the repository (for example, `/etc/phishguard/api.env`) with a newly generated bearer token and a private evidence directory:

```text
PHISHGUARD_SANDBOX_TOKEN=<generate a unique random value>
PHISHGUARD_SANDBOX_DATA=/var/lib/phishguard/evidence
HF_HOME=/var/lib/phishguard/huggingface
```

Restrict the file to the service account (`chmod 600`). Never commit the token, paste it into source control, or expose it in a public presentation. Create the evidence directory with permissions for that account.

Start the API under a process manager such as systemd, loading that environment file. Bind Uvicorn to `127.0.0.1:8000`; do not publish port 8000 directly. The Gradio interface reads the same token from the environment and calls the API over loopback, so the token is not sent to the browser.

For an existing API-only deployment, install the new dependency before starting the Gradio service:

```bash
.venv/bin/pip install gradio==5.49.1
sudo systemctl restart phishguard-api.service
```

Install the presentation interface as a separate loopback-only service:

```bash
sudo cp deploy/phishguard-gradio.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now phishguard-gradio.service
sudo systemctl status phishguard-gradio.service --no-pager
```

The service listens on `127.0.0.1:7860`. Configure Caddy to terminate TLS and reverse proxy the public hostname to that service:

```caddyfile
phishguard-ai.spaincentral.cloudapp.azure.com {
    reverse_proxy 127.0.0.1:7860
}
```

Keep ports 80 and 443 open for Caddy and certificate renewal. Do not expose ports 8000 or 7860 publicly. The React Explorer remains available on the API service at `/explorer/` for local use; the public hostname serves the Gradio presentation interface.

The public interface intentionally has no sandbox shutdown control. Manage the API, Gradio, and Docker services from the VM instead. The legacy `sandbox_client.py` shipped with the source bundle contains a fixed token and Windows-specific Docker paths; do not install or reuse it.

The API host must use the same local Docker daemon where `phishguard-browser:local` was built. If using a rootless or non-default daemon, set `PHISHGUARD_DOCKER_SOCKET` to its socket path in the service environment. The worker image is launched with `--pull=never`, so rebuild it whenever `Dockerfile.sandbox` or its worker files change.

Fusion runs in the scan worker after the isolated browser returns its viewport screenshot. The worker loads model weights for each scan, so allow a warm-up scan before the presentation. Hugging Face must be reachable for the first ViT base-model download unless its cache is pre-populated. Branch C defaults to local RapidOCR; `PHISHGUARD_BRANCH_C_OCR_BACKEND=baidu_cuda` opts into the pinned Baidu model code, requires a CUDA GPU, and downloads about 6.67 GB of OCR weights. The standard demo does not need this large OCR backend.

## Before the presentation

1. Verify the HTTPS URL and firewall rules from the same browser/network the committee will use; keep the API token only in the server environment.
2. Submit a benign test URL and confirm that the report reaches a terminal state and includes the expected screenshot and model status.
3. Keep a locally available demo URL and a recorded backup; external sites can change or become unavailable.
4. Confirm the VM can access the expected Docker image and evidence directory after a service restart.

The fusion report shows the URL, ViT screenshot, and OCR probabilities, the selected fusion/fallback source, the decision threshold, and reliability. Older replay records retain their original prediction when present; replay does not rerun the model.
