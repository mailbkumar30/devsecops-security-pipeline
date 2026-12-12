FROM python:3.12-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Refresh Debian stable packages in the same layer as the package-index update.
# --with-new-pkgs permits security fixes that require additional dependencies.
# The demo service uses only the Python standard library, so setuptools is not required at runtime.
RUN set -eux; \
    apt-get update; \
    apt-get upgrade -y --with-new-pkgs --no-install-recommends; \
    rm -rf /var/lib/apt/lists/*; \
    python -m pip install --no-cache-dir --upgrade "pip==26.3.1"; \
    python -m pip --version; \
    python -c 'import pathlib, shutil; roots = (pathlib.Path("/usr/local/lib"), pathlib.Path("/usr/lib")); patterns = ("setuptools", "setuptools-*.dist-info", "setuptools*.egg-info"); entries = [p for root in roots for pattern in patterns for p in root.rglob(pattern)]; [shutil.rmtree(p) if p.is_dir() else p.unlink() for p in sorted(entries, key=lambda p: len(p.parts), reverse=True) if p.exists()]; remaining = [p for root in roots for pattern in patterns for p in root.rglob(pattern)]; assert not remaining, [str(p) for p in remaining]; print("Verified setuptools removed from runtime image")'

WORKDIR /app

RUN groupadd --system app && useradd --system --gid app --no-create-home app

COPY app/ ./app/

USER app
EXPOSE 8000

CMD ["python", "-m", "app.main"]
