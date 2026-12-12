# Copyright 2026 Ying Xie (sonic-attestz)
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Unified sonic-attestz container packaging EnrollZ & AttestZ services,
# reference CLIs, and the device emulator for SONiC Secure Boot testing.
#
# Build:
#   docker build -t sonic-attestz:latest .
# Run self-contained demo:
#   docker run --rm sonic-attestz:latest demo

FROM golang:1.26 AS builder

WORKDIR /workspace

COPY go.mod go.sum ./
RUN go mod download

COPY proto/ proto/
COPY service/ service/
COPY device/ device/
COPY cmd/ cmd/
COPY test/ test/

RUN CGO_ENABLED=0 GOOS=linux go build -buildvcs=false -o /out/enrollz-sut ./test/enrollz/sut/controller && \
    CGO_ENABLED=0 GOOS=linux go build -buildvcs=false -o /out/attestz-sut ./test/attestz/sut/controller && \
    CGO_ENABLED=0 GOOS=linux go build -buildvcs=false -o /out/enrollz-cli ./service/emulator && \
    CGO_ENABLED=0 GOOS=linux go build -buildvcs=false -o /out/attest-cli ./service/attest/reference && \
    CGO_ENABLED=0 GOOS=linux go build -buildvcs=false -o /out/device-emulator ./device/emulator && \
    CGO_ENABLED=0 GOOS=linux go build -buildvcs=false -o /out/sonic-attestz-agent ./cmd/sonic-attestz-agent

FROM debian:bookworm-slim

# hadolint ignore=DL3008
RUN groupadd -r -g 10001 attestz && useradd -r -u 10001 -g attestz -m -d /app attestz && \
    apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates openssl supervisor && \
    rm -rf /var/lib/apt/lists/* && \
    mkdir -p /var/lib/sonic-attestz/certs && \
    chown -R 10001:10001 /var/lib/sonic-attestz

WORKDIR /app

COPY --from=builder /out/* /usr/local/bin/
COPY scripts/demo.sh /usr/local/bin/sonic-attestz-demo
COPY scripts/service.sh /usr/local/bin/sonic-attestz-service
COPY scripts/entrypoint.sh /usr/local/bin/sonic-attestz-entrypoint
RUN chmod 755 /usr/local/bin/sonic-attestz-demo /usr/local/bin/sonic-attestz-service /usr/local/bin/sonic-attestz-entrypoint && \
    chown -R 10001:10001 /app

USER 10001:10001

VOLUME ["/var/lib/sonic-attestz"]

EXPOSE 9998 9999 4321

HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/bin/bash", "-c", "if [ -f /tmp/supervisord.pid ]; then exec 3<>/dev/tcp/127.0.0.1/${ENROLLZ_PORT:-9998} && exec 4<>/dev/tcp/127.0.0.1/${ATTESTZ_PORT:-9999}; else test -x /usr/local/bin/sonic-attestz-entrypoint; fi"]

ENTRYPOINT ["/usr/local/bin/sonic-attestz-entrypoint"]
CMD ["demo"]
