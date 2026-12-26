FROM toniblyx/prowler:5.54.0@sha256:33862a34842c21148baf27eb8c011df5af1c2c905417548c386cf5d3a3d25256

USER root
RUN python3 -m ensurepip --upgrade && python3 -m pip install --no-cache-dir httpx==0.28.1 redis==5.2.1

WORKDIR /app
COPY common/worker_base.py ./worker_base.py
COPY prowler/run.py ./run.py

RUN (id -u scanner >/dev/null 2>&1 || useradd --create-home --uid 10001 scanner) && chown -R 10001:10001 /app
USER 10001
ENTRYPOINT []
CMD ["python3", "run.py"]
