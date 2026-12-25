# Built on the runner's own platform for both: Go compiles for the other one
# without emulation.
FROM --platform=$BUILDPLATFORM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS build
WORKDIR /src
COPY . .
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w" -o /out/netbird-forwardauth .

# The program, and the certificate authorities it checks the NetBird server's
# certificate against.
FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/netbird-forwardauth /netbird-forwardauth

# Any uid will do that can read its two files.
USER 65532:65532
EXPOSE 8080

# Healthy while it can tell which device a request comes from.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --start-interval=1s --retries=3 \
    CMD ["/netbird-forwardauth", "healthcheck"]
ENTRYPOINT ["/netbird-forwardauth"]
