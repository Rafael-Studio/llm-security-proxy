# Stage 1: install the package into a virtual environment. pip and the build
# backend stay here and never reach the final image.
FROM python:3.12-slim AS builder

WORKDIR /build
COPY pyproject.toml LICENSE ./
COPY src ./src
RUN python -m venv --without-pip /opt/venv \
    && python -m pip --python /opt/venv/bin/python install --no-cache-dir .

# Stage 2: the runtime image.
FROM python:3.12-slim

# The base image includes pip. An attacker inside the container could use it to
# fetch tools, and the app does not need it. ensurepip goes too, because it
# holds a copy that can reinstall pip offline.
RUN python -m pip uninstall --yes --root-user-action=ignore pip \
    && rm -r /usr/local/lib/python3.12/ensurepip \
    && groupadd --gid 10001 app \
    && useradd --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app \
    && install --directory --owner=app --group=app /app/logs

# Owned by root, so a compromised app cannot rewrite its own code.
COPY --from=builder /opt/venv /opt/venv

WORKDIR /app
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AUDIT_LOG_PATH=stdout

# Numeric, so that Kubernetes can verify it is not root (runAsNonRoot).
USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"]

# Access logs are off because they would mix plain text into the JSON audit log
# on stdout. Uvicorn writes its other messages to stderr.
CMD ["uvicorn", "llm_security_proxy.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
