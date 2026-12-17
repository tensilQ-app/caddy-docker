ARG BUILDER_IMAGE
ARG RUNTIME_IMAGE
FROM --platform=$BUILDPLATFORM ${BUILDER_IMAGE} AS builder
ARG TARGETOS
ARG TARGETARCH
ARG TARGETVARIANT
ENV GOTOOLCHAIN=local GOWORK=off CGO_ENABLED=0
WORKDIR /src
COPY .build/source/go.mod .build/source/go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY .build/source/ ./
COPY .build/info/pins.tsv .build/info/go-version.txt /verify/
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    if [ "$TARGETARCH" = arm ]; then export GOARM="${TARGETVARIANT#v}"; fi && \
    GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o /out/caddy . && \
    go version -m /out/caddy > /out/binary-modules.txt && \
    test "$(awk 'NR == 1 {print $2}' /out/binary-modules.txt)" = "$(cat /verify/go-version.txt)" && \
    awk 'NR == FNR {pins[$2]=$3; next} $1 == "dep" && ($2 in pins) && $3 == pins[$2] {delete pins[$2]} END { for (p in pins) { print "Missing binary dependency:", p, pins[p] > "/dev/stderr"; failed=1 } exit failed }' /verify/pins.tsv /out/binary-modules.txt

FROM ${RUNTIME_IMAGE} AS stock

FROM stock AS runtime
RUN --mount=type=bind,from=builder,source=/out/caddy,target=/tmp/caddy-binary \
    set -eu; \
    set --; \
    for requirement in 'libcrypto3>=3.5.10-r0' 'libssl3>=3.5.10-r0'; do \
        package="${requirement%%>=*}"; \
        minimum="${requirement#*>=}"; \
        installed="$(awk -v package="$package" '/^P:/ { name = substr($0, 3) } /^V:/ && name == package { print substr($0, 3); exit }' /lib/apk/db/installed)"; \
        if [ -z "$installed" ] || [ "$(apk version -t "$installed" "$minimum")" = "<" ]; then \
            set -- "$@" "$requirement"; \
        fi; \
    done; \
    if [ "$#" -gt 0 ]; then apk add --no-cache --upgrade "$@"; fi; \
    install -m 0755 /tmp/caddy-binary /usr/bin/caddy; \
    setcap cap_net_bind_service=+p /usr/bin/caddy

FROM scratch AS binary-inventory
COPY --from=builder /out/binary-modules.txt /binary-modules.txt
COPY --from=stock /usr/bin/caddy /stock-caddy
COPY --from=stock /lib/apk/db/installed /stock-apk-installed
COPY --from=runtime /lib/apk/db/installed /apk-installed
COPY --from=stock /etc/alpine-release /alpine-release
COPY --from=stock /etc/caddy/Caddyfile /stock-Caddyfile
COPY --from=stock /usr/share/caddy/index.html /stock-index.html

FROM runtime
ARG VERSION
ARG IMAGE_VERSION
ARG CREATED
ARG SOURCE_URL
ARG SOURCE_ARTIFACT
ARG REVISION
ARG FINGERPRINT
ARG BUILD_ID
ARG BUILDER_IMAGE
ARG RUNTIME_IMAGE
LABEL org.opencontainers.image.title="Caddy Custom" \
      org.opencontainers.image.version="${IMAGE_VERSION}" \
      io.github.caddy-custom.caddy-version="${VERSION}" \
      org.opencontainers.image.source="${SOURCE_URL}" \
      org.opencontainers.image.licenses="" \
      io.github.caddy-custom.source-artifact="${SOURCE_ARTIFACT}" \
      org.opencontainers.image.documentation="${SOURCE_URL}#readme" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}" \
      org.opencontainers.image.base.name="${RUNTIME_IMAGE}" \
      io.github.caddy-custom.builder="${BUILDER_IMAGE}" \
      io.github.caddy-custom.fingerprint="${FINGERPRINT}" \
      io.github.caddy-custom.build-id="${BUILD_ID}"
COPY --from=builder /out/binary-modules.txt /usr/share/caddy-custom/binary-modules.txt
COPY .build/info/ /usr/share/caddy-custom/
