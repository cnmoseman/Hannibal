# Operator image — one-shot mTLS push client (alice/bob).
# Build context = prototype root (needs core/ + operator_agent/).
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Reads OPERATOR_ID / COMMAND_POST_URL / CLIENT_CERT / CLIENT_KEY / CA_ROOT
# from env; waits for the endpoint, then pushes a sample batch over mTLS.
CMD ["python", "-m", "operator_agent.sync"]
