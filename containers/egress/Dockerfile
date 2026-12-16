# zerqon-egress-proxy sidecar (governance A2): the ONLY exit of a task's
# internal docker network. Built once per host from the repo root:
#
#   docker build -t zerqon-egress-proxy:dev -f containers/egress/Dockerfile .
#
# Alpine (not scratch) on purpose: the manager's readiness probe runs
# busybox `wget` inside the container.

FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/zerqon-egress-proxy ./cmd/zerqon-egress-proxy
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -o /out/zerqon-egress-proxy ./cmd/zerqon-egress-proxy

FROM alpine:3.21
RUN adduser -D -u 10001 egress
COPY --from=build /out/zerqon-egress-proxy /usr/local/bin/zerqon-egress-proxy
USER 10001
EXPOSE 8790
ENTRYPOINT ["/usr/local/bin/zerqon-egress-proxy"]
