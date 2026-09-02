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

# Build context = prototype root; the service needs the signer/ + core/ packages.
COPY . .
RUN chmod +x signer/entrypoint.sh

# Drop root: run the signing sidecar as an unprivileged user.
RUN useradd --create-home --uid 10001 app && chown -R app /app
USER app

EXPOSE 9001

# The entrypoint bootstraps step-ca trust + the provisioner password, then execs
# uvicorn (--workers 1: signing is serial and cheap).
CMD ["/bin/sh", "signer/entrypoint.sh"]
