# Two images from the repository root:
#
#   docker build -f core/Dockerfile .                     the API (core/serve.py)
#   docker build -f core/Dockerfile --target operator .   what runs beside it on a server
#                 (core/operate.py): it signs, backs up, publishes, and has the tools of a node
#
# core/docker-compose.yml starts the API alone, deploy/compose.yml both.
#
# The API imports both `core.*` and top-level modules from core/, the
# evidence-export endpoint loads tools/rf_export_evidence.py, and SLH-DSA comes
# from verifier/rf_slhdsa.py, so the images keep the repository layout under /app.
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=random \
    PYTHONPATH=/app:/app/core \
    RF_DATA_DIR=/data \
    RF_LOG=json

WORKDIR /app

# Apply Debian security fixes published after the pinned base image was
# built, so the image never ships an OS package with a known, already-fixed
# vulnerability (enforced by the Trivy image gate in container.yml). The base
# digest itself is refreshed by Dependabot.
RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get upgrade --yes && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

COPY core/requirements.txt /tmp/requirements.txt

# Install the hash-locked runtime set, then remove pip itself: the running
# service never installs anything, so the image ships without pip.
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt && \
    rm -f /tmp/requirements.txt && \
    python -m pip uninstall --yes pip

RUN useradd \
    --create-home \
    --uid 10001 \
    --shell /usr/sbin/nologin \
    rightsframes && \
    mkdir -p /data && \
    chown 10001:10001 /data

VOLUME ["/data"]


# rclone, for backups and copies on S3, SFTP and other storage: built from the source that
# deploy/rclone/go.sum names by hash, because rclone's own programs of this version still have
# libraries with known, already fixed flaws. go.mod holds the version.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS rclone
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY deploy/rclone/go.mod deploy/rclone/go.sum ./
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} GOTOOLCHAIN=local go build -mod=readonly -trimpath \
    -ldflags "-s -w -X github.com/rclone/rclone/fs.Version=$(go list -m -f '{{.Version}}' github.com/rclone/rclone)" \
    -o /rclone github.com/rclone/rclone


FROM base AS operator

RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends git openssh-client && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

COPY --from=rclone /rclone /usr/local/bin/rclone
COPY core/ /app/core/
COPY tools/ /app/tools/
COPY verifier/ /app/verifier/
RUN python -m compileall -q /app

USER 10001

# Healthy: the last round found nothing wrong (python -m core.operate status says what it found).
HEALTHCHECK \
    --interval=60s \
    --timeout=10s \
    --start-period=300s \
    --start-interval=5s \
    --retries=3 \
    CMD ["python", "-m", "core.operate", "status"]

CMD ["python", "-m", "core.operate"]


# The last stage is what a build without --target gives.
FROM base AS api

ENV RF_EXPORT_DIR=/data/exports \
    RF_HOST=0.0.0.0

COPY core/ /app/core/
COPY tools/rf_export_evidence.py /app/tools/rf_export_evidence.py
# SLH-DSA, which signs rf.anchor.v6 anchors (core/rf_keys.py), and the checkpoint
# checks the evidence exporter runs on a witnessed checkpoint.
COPY verifier/rf_slhdsa.py verifier/rf_witness.py /app/verifier/
RUN python -m compileall -q /app

USER 10001

EXPOSE 8000

HEALTHCHECK \
    --interval=30s \
    --timeout=5s \
    --start-period=20s \
    --retries=3 \
    CMD ["python", "-m", "core.ready"]

CMD ["python", "-m", "core.serve"]
