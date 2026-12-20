FROM casjaysdev/go:latest AS builder

ARG TARGETARCH
ARG VERSION=devel
ARG COMMIT_ID=N/A
ARG BUILD_EPOCH=0
ARG OFFICIAL_SITE=

WORKDIR /build
RUN apk add --no-cache bash git
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN bash ./scripts/verify-generated-api.sh
RUN mkdir -p /out && CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} GOFLAGS=-buildvcs=false go build -trimpath -ldflags "-s -w -X main.Version=${VERSION} -X main.CommitID=${COMMIT_ID} -X main.BuildEpoch=${BUILD_EPOCH} -X main.OfficialSite=${OFFICIAL_SITE}" -o /out/wordList ./src

FROM alpine:latest
RUN apk upgrade --no-cache && apk add --no-cache bash ca-certificates curl git i2pd tini tor tzdata
COPY --from=builder /out/wordList /usr/local/bin/wordList
COPY docker/rootfs/ /
RUN chmod 755 /usr/local/bin/wordList /usr/local/bin/entrypoint.sh
ENV TZ=America/New_York DATABASE_DIR=/data/db/sqlite
EXPOSE 80
HEALTHCHECK --interval=5m --timeout=15s --start-period=10m --retries=3 CMD /usr/local/bin/wordList --status || exit 1
STOPSIGNAL SIGRTMIN+3
ENTRYPOINT ["tini", "-p", "SIGTERM", "--", "/usr/local/bin/entrypoint.sh"]
