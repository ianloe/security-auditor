FROM toniblyx/prowler:5.54.0@sha256:33862a34842c21148baf27eb8c011df5af1c2c905417548c386cf5d3a3d25256 AS prowler_base

FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
COPY --from=prowler_base /usr/local /usr/local
RUN pip install --no-cache-dir httpx==0.28.1 redis==5.2.1

WORKDIR /app
COPY common/worker_base.py ./worker_base.py
COPY prowler/run.py ./run.py

RUN useradd --create-home --uid 10001 scanner && chown -R scanner:scanner /app
USER scanner
CMD ["python", "run.py"]
