FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install Python requirements
COPY requirements.txt /app/
RUN pip install --upgrade pip && pip install -r requirements.txt

# Copy backend source code, migrations, and configuration
COPY app/ /app/app/
COPY data/ /app/data/
ENV DATA_DIR=/app/data STORAGE_DIR=/app/storage
COPY migrations/ /app/migrations/
COPY alembic.ini /app/

# Create persistent storage directory
RUN mkdir -p /app/storage

# Expose default port
EXPOSE 8000

# Start command: run alembic migrations then uvicorn on $PORT
CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
