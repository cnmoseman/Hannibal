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

EXPOSE 8000

# App reads DATABASE_URL / COMMAND_POST_TRUST_FILE from env at boot.
CMD ["uvicorn", "command_post.app:app", "--host", "0.0.0.0", "--port", "8000"]
