# Copyright (C) the wtd authors (see AUTHORS)
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Release image of wtd. Build from the Server/ directory:
#   docker build --build-arg VERSION=1.2.3 -t wtd:1.2.3 .
# Base images are pinned by digest; Go modules are checked against go.sum. Multi-platform
# (linux/amd64, linux/arm64): Go cross-compiles on the build machine, no emulation needed.

FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-trimpath
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
ARG TARGETOS=linux
ARG TARGETARCH
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH go build -ldflags "-s -w -X main.version=${VERSION}" -o /out/wtd ./cmd/wtd

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
# nftables: the firewall (stage T4). Nothing else: no shell tools are needed at run time.
RUN apk add --no-cache nftables \
 && install -d -m 0700 /var/lib/wtd \
 && install -d -m 0755 /usr/share/doc/wtd
COPY --from=build /out/wtd /usr/local/bin/wtd
COPY deploy/wtd.json /etc/wtd/wtd.json
COPY LICENSE AUTHORS /usr/share/doc/wtd/
ARG VERSION=dev
LABEL org.opencontainers.image.title="wtd" \
      org.opencontainers.image.description="WireTunnels server: WireGuard networks managed from the WireTunnels app" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.version="${VERSION}"
VOLUME /var/lib/wtd
HEALTHCHECK --interval=30s --timeout=6s --start-period=30s --retries=3 \
  CMD ["wtd", "healthcheck", "-config", "/etc/wtd/wtd.json"]
ENTRYPOINT ["wtd"]
CMD ["start", "-config", "/etc/wtd/wtd.json"]
