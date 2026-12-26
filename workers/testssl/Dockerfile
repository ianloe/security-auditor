FROM drwetter/testssl.sh:3.2@sha256:4d416222ad11e88e16c715e99ebb159a8f535e2f052dd722099e0a3955202e82 AS testssl_base

FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f

RUN apt-get update && apt-get install -y --no-install-recommends bash openssl dnsutils coreutils procps && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir httpx==0.28.1 redis==5.2.1

COPY --from=testssl_base /home/testssl /opt/testssl
RUN ln -s /opt/testssl/testssl.sh /usr/local/bin/testssl.sh

WORKDIR /app
COPY common/worker_base.py ./worker_base.py
COPY testssl/run.py ./run.py

RUN useradd --create-home --uid 10001 scanner && chown -R scanner:scanner /app /opt/testssl
USER scanner
CMD ["python", "run.py"]
