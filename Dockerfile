FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE /app/
COPY bbp_relay /app/bbp_relay
RUN python3 -m pip install --no-cache-dir . \
 && rm -rf /app/build /app/bbp_relay.egg-info \
 && install -d -o 65532 -g 65532 /data

USER 65532:65532
