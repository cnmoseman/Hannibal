.PHONY: dev build install test clean clean-all

# One-command dev startup: builds frontend then runs backend (which serves it)
dev: install build-frontend
	uv run hannibal

# Install all deps (Python + Node)
install:
	uv sync
	cd frontend && npm install

# Build React assets into frontend/dist/
build-frontend:
	cd frontend && npm run build

# Run tests
test:
	uv run pytest tests/ -v --tb=short

# Run tests with coverage
test-cov:
	uv run pytest tests/ -v --cov=src --cov-report=term-missing

# Remove build artifacts only — SAFE, keeps engagement DB + audit log.
clean:
	rm -rf frontend/dist frontend/node_modules .venv __pycache__

# Also wipe engagement data — DESTRUCTIVE. Deletes the SQLite DB and audit log.
clean-all: clean
	@echo "About to delete engagement DB (*.db) + audit.log. Ctrl-C to abort."
	@sleep 3
	rm -f *.db audit.log
