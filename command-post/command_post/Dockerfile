# Command Post image — mTLS-fronted FastAPI push receiver.
# Build context = prototype root (needs core/ + command_post/).
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Deps first — cache layer independent of source churn.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Prototype tree: pure core + app package.
COPY . .

# Drop root: run the internet-facing process as an unprivileged user.
RUN useradd --create-home --uid 10001 app && chown -R app /app
USER app

EXPOSE 8000

# App reads DATABASE_URL / COMMAND_POST_TRUST_FILE from env at boot.
# --workers 1 is REQUIRED, not incidental: PgStore is one connection under an
# RLock (see db.py) and concurrent workers would race on audit_chain.seq and lose
# merges. Pin it explicitly so a default change can't silently break correctness.
CMD ["uvicorn", "command_post.app:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
