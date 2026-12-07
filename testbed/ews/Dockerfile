# Engineering workstation (EWS): "ews" tool + versioned PLC programs
FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN pip install --no-cache-dir pymodbus==3.11.4 requests==2.32.3 \
 && useradd --uid 1000 --create-home --shell /bin/bash ingenieur
COPY ews.py /usr/local/bin/ews
COPY programs/ /home/ingenieur/programmes/
USER ingenieur
WORKDIR /home/ingenieur
CMD ["sleep", "infinity"]
