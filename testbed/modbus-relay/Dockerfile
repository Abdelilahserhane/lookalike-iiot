# Side-car Modbus TCP relay of the HMI: short session per cycle. Standard library.
FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY relay.py /app/relais.py
USER 1000
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD python -c "import socket; socket.create_connection(('127.0.0.1', 15021), 2).close()"
ENTRYPOINT ["python", "/app/relais.py"]
