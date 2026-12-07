# Flow extraction (NFStream) of closed captures
FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN pip install --no-cache-dir nfstream==6.6.0 \
 && python -c "import nfstream" \
 && useradd --uid 1000 --no-create-home --shell /usr/sbin/nologin flux
COPY flows.py /usr/local/bin/flows.py
USER flux
CMD ["python", "/usr/local/bin/flows.py"]
