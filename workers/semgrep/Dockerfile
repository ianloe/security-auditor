FROM semgrep/semgrep:1.189.0@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40 AS semgrep_base

FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
COPY --from=semgrep_base /usr/local /usr/local
RUN pip install --no-cache-dir httpx==0.28.1 redis==5.2.1

WORKDIR /app
COPY common/worker_base.py ./worker_base.py
COPY semgrep/run.py ./run.py

RUN useradd --create-home --uid 10001 scanner && chown -R scanner:scanner /app
USER scanner
CMD ["python", "run.py"]
