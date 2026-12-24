# syntax=docker/dockerfile:1
#
# Multi-stage image: build the React console, build the Go binary, then ship a
# small runtime with only the binary and the built UI. PostgreSQL is external
# (see docker-compose.yml); the container has no database of its own.

FROM node:22-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM golang:1.27-alpine AS build
WORKDIR /src
# The built UI feeds the binary's //go:embed (web/embed.go), so the shipped
# image carries the console inside the binary itself.
COPY --from=web /src/web/dist ./web/dist
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/zerqon ./cmd/zerqon \
 && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/zerqon-runner ./cmd/zerqon-runner

FROM alpine:3.21
# docker-cli: the sandbox runner service launches worker containers through
# the host daemon's socket (compose profile "sandbox"). The console itself
# never invokes it.
RUN adduser -D -u 10001 zerqon && apk add --no-cache ca-certificates docker-cli
WORKDIR /app
COPY --from=build /out/zerqon /usr/local/bin/zerqon
COPY --from=build /out/zerqon-runner /usr/local/bin/zerqon-runner
USER zerqon
EXPOSE 8787
ENTRYPOINT ["zerqon"]
CMD ["web", "--addr", "0.0.0.0:8787"]
