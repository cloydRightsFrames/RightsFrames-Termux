# Build context is the repository root (see core/docker-compose.yml):
#   docker compose -f core/docker-compose.yml up --build
# The API imports both `core.*` and top-level modules from core/, the
# evidence-export endpoint loads tools/rf_export_evidence.py, and SLH-DSA comes
# from verifier/rf_slhdsa.py, so the image keeps the repository layout under /app.
FROM python:3.15-slim@sha256:65a65fc7b30b06cb6df4930fd4650697cb23f4c2698ab81fc87e4b031bc36928

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONHASHSEED=random \
    PYTHONPATH=/app:/app/core \
    RF_DATA_DIR=/data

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

COPY core/ /app/core/
COPY tools/rf_export_evidence.py /app/tools/rf_export_evidence.py
# SLH-DSA, which signs rf.anchor.v6 anchors (core/rf_keys.py), and the checkpoint
# checks the evidence exporter runs on a witnessed checkpoint.
COPY verifier/rf_slhdsa.py verifier/rf_witness.py /app/verifier/

RUN useradd \
    --create-home \
    --uid 10001 \
    --shell /usr/sbin/nologin \
    rightsframes && \
    mkdir -p /data && \
    chown -R 10001:10001 /app /data && \
    python -m compileall -q /app

USER 10001

VOLUME ["/data"]

EXPOSE 8000

HEALTHCHECK \
    --interval=30s \
    --timeout=5s \
    --start-period=20s \
    --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

CMD ["uvicorn", "core.app:app", "--host", "0.0.0.0", "--port", "8000"]
