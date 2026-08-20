FROM golang:1.25-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/opslens-server ./cmd/opslens-server

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/opslens-server /opslens-server
VOLUME ["/data"]
EXPOSE 8443
ENTRYPOINT ["/opslens-server","--listen=0.0.0.0:8443","--allow-wildcard-bind","--data-dir=/data","--db=/data/opslens.db"]
