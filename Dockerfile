FROM --platform=$BUILDPLATFORM golang:1.22-alpine AS build

ARG TARGETOS
ARG TARGETARCH

WORKDIR /src

COPY go.mod ./
RUN go mod download

COPY . ./
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build \
    -trimpath \
    -ldflags="-s -w" \
    -o /out/terraria-proxy .

FROM alpine:3.21

RUN addgroup -S app && adduser -S -G app app

COPY --from=build /out/terraria-proxy /usr/local/bin/terraria-proxy

USER app
WORKDIR /app

EXPOSE 7777/udp
EXPOSE 8888/udp

ENTRYPOINT ["/usr/local/bin/terraria-proxy"]
