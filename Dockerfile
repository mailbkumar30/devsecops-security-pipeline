FROM python:3.12-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Refresh Debian stable packages in the same layer as the package-index update.
# --with-new-pkgs permits security fixes that require additional dependencies.
RUN set -eux; \
    apt-get update; \
    apt-get upgrade -y --with-new-pkgs --no-install-recommends; \
    rm -rf /var/lib/apt/lists/*; \
    python -m pip install --no-cache-dir --upgrade "pip==26.3.1" "setuptools==84.2.1"; \
    python -m pip --version; \
    python -m pip show setuptools; \
    python -c 'import pathlib, shutil; expected = "setuptools-84.2.1.dist-info"; roots = (pathlib.Path("/usr/local/lib"), pathlib.Path("/usr/lib")); entries = [p for root in roots for pattern in ("setuptools-*.dist-info", "setuptools*.egg-info") for p in root.rglob(pattern) if p.is_dir()]; stale = [p for p in entries if p.name != expected]; [shutil.rmtree(p) for p in stale]; remaining = [p for root in roots for p in root.rglob("setuptools-*.dist-info")]; assert len(remaining) == 1 and remaining[0].name == expected, [str(p) for p in remaining]; print("Verified setuptools metadata:", remaining[0])'

WORKDIR /app

RUN groupadd --system app && useradd --system --gid app --no-create-home app

COPY app/ ./app/

USER app
EXPOSE 8000

CMD ["python", "-m", "app.main"]
