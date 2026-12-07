# "Attacker" container of the testbed: UNAUTHORIZED host of an internal zone ("attaque" profile).
# Internal Docker zone, no route to the Internet. No real offensive payload: it replays,
# from an uninventoried address, STANDARD ICS and reconnaissance operations (scan,
# Modbus/OPC UA enumeration, FC6 write, MQTT publication) to produce the classes
# "attack" and "disguised attack" of the dataset, on a SIMULATED containerized testbed.
FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Reconnaissance/campaign tools: nmap (discovery, connect mode -sT), MQTT client.
RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap mosquitto-clients iproute2 hping3 curl \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir requests==2.32.3 pymodbus==3.11.4 paho-mqtt==2.1.0 scapy==2.6.1 \
 && useradd --uid 1000 --no-create-home --shell /usr/sbin/nologin atk
COPY upload.py /atk/televerser.py
COPY runtime.py /atk/runtime.py
COPY modbus.py /atk/modbus.py
COPY mqtt.py /atk/mqtt.py
COPY recon.py /atk/recon.py
COPY exfil.py /atk/exfil.py
COPY dos.py /atk/dos.py
COPY mitm.py /atk/mitm.py
COPY lateral.py /atk/lateral.py
COPY agent.sh /atk/agent.sh
USER atk
# Without argument, the container stays available for `docker compose exec`.
CMD ["sleep", "infinity"]
