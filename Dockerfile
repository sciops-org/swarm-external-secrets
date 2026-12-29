FROM golang:1.25-alpine AS builder

WORKDIR /app

ARG BITWARDEN=false
RUN case "$BITWARDEN" in \
      true) apk add --no-cache gcc musl-dev ;; \
      false) ;; \
      *) echo "BITWARDEN must be true or false" >&2; exit 1 ;; \
    esac
COPY . .
# Resolve dependencies for the selected build only. The default build skips
# the Bitwarden SDK and its precompiled native libraries.
RUN --mount=type=cache,target=/go/pkg/mod \
    if [ "$BITWARDEN" = true ]; then \
      CGO_ENABLED=1 GOOS=linux go build -tags bitwarden \
        -ldflags '-linkmode external -extldflags "-static"' -o swarm-external-secrets .; \
    else \
      CGO_ENABLED=0 GOOS=linux go build -a -installsuffix cgo -o swarm-external-secrets .; \
    fi

FROM alpine:latest
RUN apk --no-cache add ca-certificates
WORKDIR /root/

COPY --from=builder /app/swarm-external-secrets .

CMD ["./swarm-external-secrets"]
