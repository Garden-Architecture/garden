# Multi-platform image indexes are pinned; update them through reviewed changes.
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS go-build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG TARGETOS=linux
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -o /out/garden-ledger ./cmd/garden-ledger && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -o /out/garden-participant-key ./cmd/garden-participant-key && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -o /out/garden-oidc-reference ./cmd/garden-oidc-reference

FROM scratch AS ledger
COPY --from=go-build /out/garden-ledger /garden-ledger
# OIDC discovery and JWKS retrieval use HTTPS; scratch has no system roots.
COPY --from=go-build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
USER 65532:65532
ENTRYPOINT ["/garden-ledger"]

# Deliberately synthetic OIDC/OAuth fixture for verifier and binding tests.
# It is not a production identity provider and must never receive real users.
FROM scratch AS identity-reference
COPY --from=go-build /out/garden-oidc-reference /garden-oidc-reference
COPY --from=go-build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
USER 65532:65532
ENTRYPOINT ["/garden-oidc-reference"]

FROM node:25-bookworm-slim@sha256:81db02c4b671288a03915da9534dbd54f96d0e7c24d80ccc54f5b36b2e684370 AS participant-build
WORKDIR /app
COPY components/registry/package.json components/registry/package-lock.json ./
RUN npm ci
COPY components/registry/tsconfig*.json ./
COPY components/registry/src ./src
RUN npm run build && npm prune --omit=dev

FROM node:25-bookworm-slim@sha256:81db02c4b671288a03915da9534dbd54f96d0e7c24d80ccc54f5b36b2e684370 AS participant
WORKDIR /app
ENV NODE_ENV=production
COPY --from=participant-build /app/dist ./dist
COPY --from=participant-build /app/node_modules ./node_modules
COPY --from=participant-build /app/package.json ./package.json
COPY --from=go-build /out/garden-participant-key /usr/local/bin/garden-participant-key
USER 65532:65532
ENTRYPOINT ["node", "/app/dist/domains/product/cli.js"]

# This developer fixture runs the real synthetic demo, including its Go build
# and TypeScript tests. It contains no actual Garden context or credentials.
FROM node:25-bookworm@sha256:78839ac448c23517f8eab2e8f7943d9b4f73979eb7f8bed2c73dbf72ff869e7b AS synthetic-demo
COPY --from=golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e /usr/local/go /usr/local/go
ENV PATH="/usr/local/go/bin:${PATH}"
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY migrations ./migrations
COPY contracts ./contracts
COPY components/registry ./components/registry
RUN npm ci --prefix components/registry
ARG GARDEN_SOURCE_REVISION=
ARG GARDEN_SOURCE_MODIFIED=
ENV GARDEN_SOURCE_REVISION=${GARDEN_SOURCE_REVISION} \
    GARDEN_SOURCE_MODIFIED=${GARDEN_SOURCE_MODIFIED}
CMD ["go", "run", "./cmd/garden-synthetic"]
