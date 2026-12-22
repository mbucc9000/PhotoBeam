# photobeam-certs: Python 3 + the lego ACME client. Built on the server by deploy.sh, never pulled.
FROM goacme/lego:v4.35.2 AS lego

FROM python:3.13.13-slim-trixie
RUN pip install --no-cache-dir cryptography==51.0.1 \
 && groupadd -g 10106 pbcerts \
 && useradd -u 10106 -g 10106 -M -d /nonexistent -s /usr/sbin/nologin pbcerts
COPY --from=lego /lego /usr/bin/lego
COPY app.py /app/app.py
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 DATA_DIR=/data PORT=8106
USER 10106:10106
WORKDIR /app
ENTRYPOINT ["python", "/app/app.py"]
