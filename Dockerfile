# Baldota AI Security Surveillance Platform
# Python 3.11 to match development, on the slim Debian base.

FROM python:3.11-slim

# UNBUFFERED so logs reach `docker logs` immediately;
# DONT_WRITE_BYTECODE keeps the image free of .pyc files.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# libpq for psycopg2, netcat for the database readiness wait.
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpq5 \
        netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*

# Requirements first, so a code change does not invalidate the dependency layer.
COPY requirements.txt /app/
RUN python -m pip install --upgrade pip && pip install -r requirements.txt

COPY main.py index.html /app/

# Run as a non-root user: a process that does not need root should not have it,
# so a compromise inside the app cannot trivially alter the image.
RUN useradd --create-home --shell /bin/bash appuser && chown -R appuser:appuser /app
USER appuser

EXPOSE 8000

# The app creates its own database and tables on startup, so no migration step
# is needed here.
CMD ["python", "main.py"]
