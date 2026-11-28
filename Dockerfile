# 4T-RECON Container Image
# PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO

FROM python:3.11-slim

LABEL maintainer="ABDELFATTAH ABDELHAMED - DEBO"
LABEL description="4T-RECON Defensive Cybersecurity & Attack Surface Intelligence CLI"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install system dependencies
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        dnsutils \
        curl && \
    rm -rf /var/lib/apt/lists/*

# Copy package manifests
COPY pyproject.toml requirements.txt ./

# Install dependencies
RUN pip install --upgrade pip && \
    pip install .

# Copy source code and tests
COPY ttrecon/ ./ttrecon/
COPY tests/ ./tests/
COPY README.md LICENSE ./

# Set non-root user for defensive execution
RUN useradd -m -u 1000 reconuser && \
    chown -R reconuser:reconuser /app
USER reconuser

ENTRYPOINT ["4trecon"]
CMD ["--help"]
