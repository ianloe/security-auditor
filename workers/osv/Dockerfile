FROM ghcr.io/google/osv-scanner:v2.7.1@sha256:a70ffffc2bfd33482953e5d6b64c6fcdb30239717a07b0f0d3ab2859ce3e4cde AS osv_bin

FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
COPY --from=osv_bin /osv-scanner /usr/local/bin/osv-scanner
RUN pip install --no-cache-dir httpx==0.28.1 redis==5.2.1

WORKDIR /app
COPY common/worker_base.py ./worker_base.py
COPY osv/run.py ./run.py

RUN useradd --create-home --uid 10001 scanner && chown -R scanner:scanner /app
USER scanner
CMD ["python", "run.py"]
