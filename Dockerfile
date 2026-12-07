FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /vault-token-checker .

FROM alpine:3.23
RUN apk add --no-cache ca-certificates
COPY --from=build /vault-token-checker /usr/local/bin/vault-token-checker
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/vault-token-checker"]
