FROM python:3.12-slim

# Self-contained relay image: the package (including dashboard.html) and its
# pinned runtime dependencies are installed into the image. No relay source is
# bind-mounted at run time.
WORKDIR /app
COPY pyproject.toml README.md LICENSE /app/
COPY bbp_relay /app/bbp_relay
RUN python3 -m pip install --no-cache-dir . \
 && rm -rf /app/build /app/bbp_relay.egg-info \
 && install -d -o 65532 -g 65532 /data

USER 65532:65532
