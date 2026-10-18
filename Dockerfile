# Reproducible verification environment for RMD-Q.
# Build:  docker build -t rmdq-verify .
# Run:    docker run --rm rmdq-verify        (ends in ALL_OK)
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential make python3 python3-pip \
        gcc-arm-none-eabi libnewlib-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN python3 -m pip install --no-cache-dir --break-system-packages \
        sympy==1.14.0 hypothesis

WORKDIR /rmdq
COPY . .

CMD ["bash", "run_all.sh"]
