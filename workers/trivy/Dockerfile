FROM ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivy_bin

FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
COPY --from=trivy_bin /usr/local/bin/trivy /usr/local/bin/trivy
RUN pip install --no-cache-dir httpx==0.28.1 redis==5.2.1

WORKDIR /app
COPY common/worker_base.py ./worker_base.py
COPY trivy/run.py ./run.py

RUN useradd --create-home --uid 10001 scanner && chown -R scanner:scanner /app
USER scanner
CMD ["python", "run.py"]
