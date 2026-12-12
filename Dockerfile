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
    python -c 'import pathlib, site, shutil; expected = "setuptools-84.2.1.dist-info"; roots = [pathlib.Path(p) for p in site.getsitepackages()]; stale = [p for root in roots for pattern in ("setuptools-*.dist-info", "setuptools*.egg-info") for p in root.glob(pattern) if p.name != expected]; [shutil.rmtree(p) if p.is_dir() else p.unlink() for p in stale]; remaining = [p.name for root in roots for p in root.glob("setuptools-*.dist-info")]; assert remaining == [expected], remaining; print("Verified setuptools metadata:", remaining[0])'

WORKDIR /app

RUN groupadd --system app && useradd --system --gid app --no-create-home app

COPY app/ ./app/

USER app
EXPOSE 8000

CMD ["python", "-m", "app.main"]
