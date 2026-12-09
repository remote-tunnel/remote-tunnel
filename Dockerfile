# syntax=docker/dockerfile:1
#
# Images of the three binaries, each alone at /<name> in a distroless static image that
# runs as uid 65532. Build one with its target, for example:
#
#   docker buildx build --target tunnel-agent -t ghcr.io/remote-tunnel/tunnel-agent:dev .
#
# The binaries are cross-compiled on the build platform, so multi-platform builds need
# no emulation for the Go compiler.

# The workflow passes the version from go.mod; this default is for local builds.
ARG GO_VERSION=1.27.4

FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-trixie AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download
# Only these directories hold Go code; a new top-level package directory must be added
# here and in .dockerignore.
COPY api ./api
COPY cmd ./cmd
COPY internal ./internal
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags='-s -w' -o /out/ \
        ./cmd/tunnel-server ./cmd/tunnel-operator ./cmd/tunnel-agent

FROM gcr.io/distroless/static-debian13:nonroot AS tunnel-server
COPY --from=build /out/tunnel-server /tunnel-server
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/tunnel-server"]

FROM gcr.io/distroless/static-debian13:nonroot AS tunnel-operator
COPY --from=build /out/tunnel-operator /tunnel-operator
USER 65532:65532
ENTRYPOINT ["/tunnel-operator"]

# The operator's init containers run "/tunnel-agent install DIR" from this image to copy
# the agent into workspace pods; it can also run the agent itself.
FROM gcr.io/distroless/static-debian13:nonroot AS tunnel-agent
COPY --from=build /out/tunnel-agent /tunnel-agent
USER 65532:65532
ENTRYPOINT ["/tunnel-agent"]
