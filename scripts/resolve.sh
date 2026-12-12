#!/bin/sh
set -eu
export GOTOOLCHAIN=local GOWORK=off CGO_ENABLED=0 GIT_TERMINAL_PROMPT=0
work=${WORK_DIR:-/work}
export GOPATH=${GOPATH_OVERRIDE:-/tmp/gopath} GOCACHE=${GOCACHE_OVERRIDE:-/tmp/gocache}

version=$1
policy=$2
platforms=$3
test "${CADDY_VERSION:-}" = "$version" || {
    echo "Official builder reports Caddy ${CADDY_VERSION:-unset}, runtime reports $version" >&2
    exit 1
}
mkdir -p "$work/info" "$work/source"
go env GOVERSION > "$work/info/go-version.txt"
xcaddy version > "$work/info/xcaddy-version.txt"
go version -m "$(command -v xcaddy)" > "$work/info/xcaddy-build.txt"

# xcaddy creates the canonical main package and the initial Go workspace.
set -- "$version"
while IFS= read -r spec; do
    set -- "$@" --with "$spec"
done < "$work/plugins.txt"
TMPDIR=$(mktemp -d)
export TMPDIR
XCADDY_SKIP_BUILD=1 xcaddy build "$@"
set -- "$TMPDIR"/buildenv*
test "$#" -eq 1 && test -f "$1/main.go"
cp "$1"/main.go "$1"/go.mod "$1"/go.sum "$work/source/"
cd "$work/source"
unset TMPDIR

caddy_module=github.com/caddyserver/caddy/v2
printf '%s\t%s\t%s\n' '-' "$caddy_module" "$version" > "$work/info/pins.tsv"
while IFS= read -r spec; do
    package=${spec%%@*}
    query=latest
    if [ "$package" != "$spec" ]; then
        query=${spec#*@}
    fi
    module=$(go list -mod=readonly -find -f '{{.Module.Path}}' "$package")
    selected=$(go list -m -f '{{.Version}}' "$module@$query")
    printf '%s\t%s\t%s\n' "$package" "$module" "$selected" >> "$work/info/pins.tsv"
done < "$work/plugins.txt"

set --
while read -r package module selected; do
    set -- "$@" "$module@$selected"
done < "$work/info/pins.tsv"
# A joint Go solve honors all exact requests or reports the incompatible inputs.
go get "$@"
case "$policy" in
    none) ;;
    patch|minor)
        flag=-u=patch
        [ "$policy" != minor ] || flag=-u
        for platform in $(printf '%s' "$platforms" | tr ',' ' '); do
            target=${platform#*/}
            if [ "${target%/*}" = arm ]; then
                GOOS=linux GOARCH=arm GOARM="${target#arm/v}" go get "$flag" ./... "$@"
            else
                GOOS=linux GOARCH="$target" go get "$flag" ./... "$@"
            fi
        done
        ;;
    *) exit 2 ;;
esac
go mod tidy
while read -r package module selected; do
    actual=$(go list -m -f '{{.Version}}{{with .Replace}} replaced by {{.Path}}{{end}}' "$module")
    if [ "$actual" != "$selected" ]; then
        printf 'Pin conflict for %s (%s): expected %s, resolved %s\n' "$package" "$module" "$selected" "$actual" >&2
        exit 1
    fi
done < "$work/info/pins.tsv"
go list -m -f '{{.Path}} {{.Version}}{{with .Replace}} => {{.Path}} {{.Version}}{{end}}' all | LC_ALL=C sort > "$work/info/go-modules.txt"
go mod graph | LC_ALL=C sort > "$work/info/go-graph.txt"
cp go.mod go.sum "$work/info/"
cp "$work/plugins.txt" "$work/info/modules.txt"
