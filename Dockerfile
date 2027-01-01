# -------- Builder Stage --------
# keep in sync with the toolchain line of go.mod and the workflow's go-version
FROM golang:1.27.5-alpine AS builder

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .

# pure-Go SQLite driver (glebarez/sqlite), so no cgo is needed
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w" -o myapp .

# data directory for the SQLite database, owned by the distroless nonroot user
RUN mkdir -p /mail_data && chown 65532:65532 /mail_data

# -------- Final Stage --------
FROM gcr.io/distroless/static-debian12:nonroot

WORKDIR /app

COPY --from=builder /app/myapp .
COPY --from=builder --chown=65532:65532 /mail_data /mail_data

ENV DB_PATH=/mail_data/emails.db
VOLUME ["/mail_data"]

EXPOSE 8080 25 143 587

ENTRYPOINT [ "./myapp" ]
CMD ["start", "--smtp-port=25", "--imap-port=143"]
