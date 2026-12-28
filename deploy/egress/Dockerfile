# The egress sidecar and its firewall init container. Build from the repo root:
#   docker build -f deploy/egress/Dockerfile -t capm-egress:dev .
FROM golang:1.27 AS build
WORKDIR /src
COPY manifest/go.mod manifest/go.sum ./manifest/
COPY cli/go.mod cli/go.sum ./cli/
COPY cli/internal/egress ./cli/internal/egress
COPY cli/cmd/capm-egress-proxy ./cli/cmd/capm-egress-proxy
WORKDIR /src/cli
RUN CGO_ENABLED=0 go build -trimpath -o /out/capm-egress-proxy ./cmd/capm-egress-proxy

FROM debian:13-slim
RUN apt-get update && apt-get install -y --no-install-recommends nftables && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/capm-egress-proxy /usr/local/bin/
COPY deploy/egress/rules.nft /etc/capm/rules.nft
USER 15001:15001
ENTRYPOINT ["capm-egress-proxy"]
