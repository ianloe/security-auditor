FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f

RUN apt-get update && apt-get install -y --no-install-recommends openssh-client lynis && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir httpx==0.28.1 redis==5.2.1

WORKDIR /app
COPY common/worker_base.py ./worker_base.py
COPY lynis/run.py ./run.py

RUN useradd --create-home --uid 10001 scanner && chown -R scanner:scanner /app
USER scanner
CMD ["python", "run.py"]
