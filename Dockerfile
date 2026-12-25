# localdns main node image.
#
# Published as ghcr.io/tiepduong7c9/localdns (linux/amd64 + linux/arm64) by
# .github/workflows/docker-image.yml; building it yourself is optional.
#
# Stage 1 builds a static binary (CGO_ENABLED=0) with the official Go image.
# It runs on the build machine's own platform ($BUILDPLATFORM) and
# cross-compiles for the target ($TARGETOS/$TARGETARCH, set by BuildKit), so
# building on an arm64 Mac for an amd64 NAS, or both platforms at once in CI,
# needs no emulation for the Go build:
#
#   docker build --platform linux/amd64 -t localdns:latest .
#   docker buildx build --platform linux/amd64,linux/arm64 .
#
# Stage 2 is distroless "static" (nonroot). Why not scratch: distroless static
# is still tiny (~2 MB) but adds a nonroot user (65532), /etc/passwd, /tmp,
# tzdata and CA certificates, and is rebuilt by Google for security fixes.
# localdns needs none of the extras today, but running as a non-root user
# needs the passwd entry, and the image stays shell-less like scratch.

FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /out/localdns ./cmd/localdns \
 && mkdir -p /out/data

FROM gcr.io/distroless/static:nonroot
LABEL org.opencontainers.image.source="https://github.com/tiepduong7c9/localdns" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.title="localdns" \
      org.opencontainers.image.description="localdns main node: LAN-only name registry for localdns agents"
COPY --from=build /out/localdns /localdns
# Owned by the nonroot user so a fresh named volume is writable.
COPY --from=build --chown=65532:65532 /out/data /data
ENV LOCALDNS_DATA_DIR=/data
VOLUME ["/data"]
# 7053/tcp: HTTPS API. 7054/udp: discovery responder (bound to 0.0.0.0 so it
# receives broadcasts). Informational only: the container must use host
# networking (see docker-compose.yml), or agents cannot discover it.
EXPOSE 7053/tcp 7054/udp
USER nonroot:nonroot
ENTRYPOINT ["/localdns"]
CMD ["server"]
