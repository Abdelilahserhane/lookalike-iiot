# IIoT MQTT sensor: one image, one container per sensor (environment variables)
FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
 && useradd --uid 1000 --create-home --shell /usr/sbin/nologin capteur
COPY sensor.py ./capteur.py
# Firmware version and variant BAKED into the image (distinct digest per tag), pair 5:
#   iiot/capteur:0.1   (default, FW_VERSION="")             base image, unchanged
#   iiot/capteur:0.2   (--build-arg FW_VERSION=0.2)          announced legitimate update
#   iiot/capteur:0.2-m (--build-arg FW_VERSION=0.2 VARIANT=m) unauthorized image (modified behaviour)
#   0.3 (FW_VERSION=0.3 PERIODE_FW=1), modified firmwares <version>-m15|m8|m4
#   (BIAIS -0.15|-0.08|-0.04), 0.1-fige (FIGE=1), 0.1-s1 (SUJET_ID=capteur-1), 0.1-p8 (BIAIS 0.08)
ARG FW_VERSION=""
ARG VARIANT=""
ARG PERIODE_FW=""
ARG BIAIS=""
ARG FIGE=""
ARG SUJET_ID=""
ENV FW_VERSION=$FW_VERSION VARIANT=$VARIANT PERIODE_FW=$PERIODE_FW BIAIS=$BIAIS FIGE=$FIGE \
    SUJET_ID=$SUJET_ID
USER capteur
ENTRYPOINT ["python", "/app/capteur.py"]
