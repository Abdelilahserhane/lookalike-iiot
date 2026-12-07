# Supervision OPC UA server: Modbus -> OPC UA gateway (asyncua)
FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
 && useradd --uid 1000 --create-home --shell /usr/sbin/nologin opcua
COPY variables.py ./
COPY server.py ./serveur.py
USER opcua
EXPOSE 4840
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD python -c "import socket; socket.create_connection(('127.0.0.1', 4840), 2).close()"
ENTRYPOINT ["python", "/app/serveur.py"]
