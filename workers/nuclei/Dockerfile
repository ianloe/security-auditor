FROM projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb AS nuclei_bin

FROM python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f

COPY --from=nuclei_bin /usr/local/bin/nuclei /usr/local/bin/nuclei
RUN pip install --no-cache-dir httpx==0.28.1 redis==5.2.1

WORKDIR /app
COPY common/worker_base.py ./worker_base.py
COPY nuclei/run.py ./run.py

RUN useradd --create-home --uid 10001 scanner && chown -R scanner:scanner /app
USER scanner
CMD ["python", "run.py"]
