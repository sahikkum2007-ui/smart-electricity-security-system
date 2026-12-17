# ── GridShield Dockerfile ─────────────────────────────────────────────────
# Multi-stage-lite: single stage using slim image.
# Non-root user (appuser) for least-privilege execution.
# Health check: polls /api/me which is unauthenticated and returns 200.

FROM python:3.11-slim

# Suppress .pyc files and enable unbuffered stdout for structured logs.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Install dependencies before copying source so this layer is cached
# when only application code changes.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Create a non-root user; chown after copying so the user owns all files.
RUN useradd --create-home --shell /bin/sh appuser

# Copy application source.
COPY . .

# Ensure the instance directory (SQLite) is writable by appuser.
RUN mkdir -p instance && chown -R appuser:appuser /app

USER appuser

# Expose the Flask port (mapped in docker-compose or -p flag).
EXPOSE 5000

# Healthcheck: /api/me returns 200 regardless of auth state.
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:5000/api/me')"

# Initialize the database on first run, then start the server.
# Using sh -c so both commands share the same container layer.
CMD ["sh", "-c", "python scripts/init_demo.py && python app.py"]
