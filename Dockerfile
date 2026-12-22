# Keeper Slack App Dockerfile
FROM python:3.11-slim

# Set working directory
WORKDIR /app

# Set environment variables
ENV HOME=/home/slack \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Create a non-root runtime user
RUN groupadd --gid 1000 slack && \
    useradd --uid 1000 --gid 1000 --home-dir /home/slack --create-home \
    --shell /usr/sbin/nologin slack

# Copy requirements first
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY src/ ./src/
COPY run_slack.py .

# Keep code readable and make the logs directory writable by the runtime user
RUN chmod -R a+rX /app/src && \
    chmod a+r /app/run_slack.py && \
    mkdir -p /app/logs && \
    chown 1000:1000 /app/logs

# Run the application as a numeric non-root user
USER 1000:1000
CMD ["python", "run_slack.py"]
