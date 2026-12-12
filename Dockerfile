FROM debian:trixie-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Install only the system Python runtime and user-management utilities.
# The application uses the Python standard library; pip and setuptools are not needed.
RUN set -eux; \
    apt-get update; \
    apt-get upgrade -y --with-new-pkgs --no-install-recommends; \
    apt-get install -y --no-install-recommends python3 passwd; \
    python3 --version; \
    python3 -c "import http.server, json"; \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

RUN groupadd --system app && useradd --system --gid app --no-create-home app

COPY app/ ./app/

USER app
EXPOSE 8000

CMD ["python3", "-m", "app.main"]
