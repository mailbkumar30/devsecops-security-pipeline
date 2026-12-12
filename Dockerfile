FROM cgr.dev/chainguard/python:latest

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# The minimal Chainguard runtime uses UID 65532 by default and provides
# /usr/bin/python as its entrypoint. The app requires only the standard library.
COPY --chown=65532:65532 app/ ./app/

EXPOSE 8000

CMD ["-m", "app.main"]
