FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /gatepass ./cmd/gatepass

FROM alpine:3.20
RUN addgroup -S gatepass && adduser -S -G gatepass gatepass
COPY --from=build /gatepass /usr/local/bin/gatepass
USER gatepass
ENTRYPOINT ["gatepass"]
