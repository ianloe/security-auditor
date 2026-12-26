FROM ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c AS zap_base

FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
RUN apt-get update && apt-get install -y --no-install-recommends default-jre-headless && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir httpx==0.28.1 redis==5.2.1 pyyaml==6.0.2 requests==2.32.3 python-owasp-zap-v2.4==0.1.0

COPY --from=zap_base /zap /zap
WORKDIR /app
COPY common/worker_base.py ./worker_base.py
COPY zap/run.py ./run.py

RUN useradd --create-home --uid 10001 scanner && chown -R scanner:scanner /app /zap
USER scanner
CMD ["python", "run.py"]
