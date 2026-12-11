FROM python:3.13-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY socradar_netwitness_connector.py .

RUN useradd --system --uid 10001 connector && mkdir -p /app/state && chown connector /app/state
USER connector

ENV CONNECTOR_STATE_FILE=/app/state/socradar_netwitness_state.json \
    PYTHONUNBUFFERED=1
ENTRYPOINT ["python", "socradar_netwitness_connector.py"]
