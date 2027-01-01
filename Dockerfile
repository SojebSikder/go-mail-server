# -------- Builder Stage --------
# keep in sync with the toolchain line of go.mod and the workflow's go-version
FROM golang:1.27.5-alpine AS builder

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .

# pure-Go SQLite driver (glebarez/sqlite), so no cgo is needed
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w" -o smail .

# data directory for the SQLite database and DKIM key, owned by the distroless nonroot user
RUN mkdir -p /mail_data && chown 65532:65532 /mail_data

# -------- Final Stage --------
FROM gcr.io/distroless/static-debian12:nonroot

WORKDIR /app

COPY --from=builder /app/smail .
COPY --from=builder --chown=65532:65532 /mail_data /mail_data

ENV DB_PATH=/mail_data/emails.db \
    LOG_FORMAT=json
VOLUME ["/mail_data"]

# 25 inbound MX, 587/465 submission, 143/993 IMAP, 8080 webmail
EXPOSE 25 587 465 143 993 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/app/smail", "healthcheck"]

ENTRYPOINT ["/app/smail"]
CMD ["start"]
