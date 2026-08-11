# CSR-signing sidecar — FastAPI + the `step` CLI, internal-only (no public port).
# Multi-stage: lift the step binary from the official smallstep image (same family
# as step-ca) onto a slim python base, so the service can run `step ca sign`.
FROM smallstep/step-cli:latest AS stepcli

FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

# The step CLI (single Go binary) from the smallstep image.
COPY --from=stepcli /usr/local/bin/step /usr/local/bin/step

WORKDIR /app
COPY signer/requirements.txt signer/requirements.txt
RUN pip install --no-cache-dir -r signer/requirements.txt

# Build context = prototype root; the service only needs the signer/ package.
COPY . .

EXPOSE 9001

# --workers 1: signing is serial and cheap; a single worker keeps step context and
# the provisioner password handling simple.
CMD ["uvicorn", "signer.app:app", "--host", "0.0.0.0", "--port", "9001", "--workers", "1"]
