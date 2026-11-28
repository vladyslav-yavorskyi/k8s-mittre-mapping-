FROM golang:1.23-alpine AS build
WORKDIR /src
COPY cjminer/main.go .
RUN go mod init cjminer >/dev/null 2>&1 && CGO_ENABLED=0 go build -o /cjminer .

FROM alpine:3.20
RUN apk add --no-cache curl ca-certificates
COPY --from=build /cjminer /usr/local/bin/cjminer
