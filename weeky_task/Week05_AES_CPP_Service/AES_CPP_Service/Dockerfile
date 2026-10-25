# Multi-stage CLI/shared-library image.
# GCM-SIV availability depends on the OpenSSL build/provider in the base image.
FROM debian:trixie-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake libssl-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DAESLAB_BUILD_QT_GUI=OFF \
 && cmake --build build -j \
 && ctest --test-dir build --output-on-failure \
 && cmake --install build --prefix /opt/aeslab

FROM debian:trixie-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends libssl3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /opt/aeslab /opt/aeslab
ENV PATH="/opt/aeslab/bin:${PATH}"
ENV LD_LIBRARY_PATH="/opt/aeslab/lib:${LD_LIBRARY_PATH}"
ENTRYPOINT ["aeslab_cli"]
CMD ["--help"]
