# Simulated process: tank, 2 pumps, valve, heater, demand; Modbus TCP I/O, truth journal
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
 && useradd --uid 1000 --create-home --shell /usr/sbin/nologin sim \
 && mkdir -p /data/truth && chown sim:sim /data/truth
COPY sim/ sim/

USER sim
EXPOSE 502
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD python -c "import socket; socket.create_connection(('127.0.0.1', 502), 2).close()"
CMD ["python", "-m", "sim.server"]
