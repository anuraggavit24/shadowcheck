# ShadowCheck - one image for all Condense apps.
# COMPONENT=simulator|detector|correlator|dashboard (set at deploy time) picks what runs; see docker/start.sh.
# Condense build and app containers cannot reach pypi.org, so every package comes from ./wheels.
# No credentials or broker addresses are baked in; they all arrive as environment variables.
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PORT=8080 \
    WORLD_DIR=/app/data/world

WORKDIR /app

COPY requirements.txt wheels/ /tmp/deps/
RUN pip install --no-index --find-links=/tmp/deps -r /tmp/deps/requirements.txt \
 && rm -rf /tmp/deps

COPY simulator/            ./simulator/
COPY data/world/           ./data/world/
COPY transforms/detector/  ./transforms/detector/
COPY transforms/correlator/ ./transforms/correlator/
COPY dashboard/            ./dashboard/
COPY docker/start.sh       ./docker/start.sh

# Repair Windows line endings if any slipped through, then run as a non-root user.
RUN sed -i 's/\r$//' ./docker/start.sh \
 && chmod +x ./docker/start.sh \
 && useradd --create-home --uid 10001 app

USER app
EXPOSE 8080

ENTRYPOINT ["/app/docker/start.sh"]
