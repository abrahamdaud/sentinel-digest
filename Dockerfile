FROM python:3.12-slim

WORKDIR /app

# System deps minimal
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY config ./config
COPY templates ./templates

RUN pip install --no-cache-dir -e ".[dev]"

# Default: show help
ENTRYPOINT ["sentinel"]
CMD ["--help"]
