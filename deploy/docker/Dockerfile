# syntax=docker/dockerfile:1
FROM golang:1.24-bookworm AS build
ARG TARGETOS=linux
ARG TARGETARCH=amd64
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . ./
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/salpd ./cmd/salpd

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/salpd /usr/local/bin/salpd
EXPOSE 8848/tcp 8800/tcp 8800/udp 17913/udp
VOLUME ["/var/lib/salp"]
ENTRYPOINT ["/usr/local/bin/salpd"]
CMD ["--config", "/etc/salp/salpd.json"]
