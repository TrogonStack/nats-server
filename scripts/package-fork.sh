#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 || $1 != /* || ! -d $1 ]]; then
    echo "usage: $0 /absolute/empty/output/directory fork-v<version>-<sha12>" >&2
    exit 1
fi
out=$(cd "$1" && pwd -P)
release=$2
cd -P "$(dirname "$0")/.."
if [[ $out == "$PWD" || $out == "$PWD"/* || -n $(ls -A "$out") ]]; then
    echo "output must be an empty directory outside the repository" >&2
    exit 1
fi

version=$(awk -F'"' '/^[[:space:]]*VERSION = "/ {print $2}' server/const.go)
commit=$(git rev-parse --verify HEAD)
revision=${commit:0:12}
if [[ -z $version || $release != "fork-v$version-$revision" ]]; then
    echo "expected release fork-v$version-$revision" >&2
    exit 1
fi

if [[ -n $(git status --porcelain) ]]; then
    echo "package from a clean checkout of the release commit" >&2
    exit 1
fi

timestamp=$(git show -s --format=%ct "$commit")
tar_cmd=tar
if command -v gtar >/dev/null; then
    tar_cmd=gtar
fi

export CGO_ENABLED=0 GOOS=linux GOWORK=off
for arch in amd64 arm64; do
    dir="$out/linux/$arch"
    mkdir -p "$dir"
    GOARCH=$arch go build -mod=readonly -trimpath -buildvcs=false \
        -ldflags "-s -w -buildid= -X github.com/nats-io/nats-server/v2/server.gitCommit=$revision" \
        -o "$dir/nats-server" .
    "$tar_cmd" --format=ustar --mtime="@$timestamp" --mode=0755 \
        --owner=0 --group=0 --numeric-owner -cf - -C "$dir" nats-server |
        gzip -n > "$out/nats-server-$release-linux-$arch.tar.gz"
done

cd "$out"
shasum -a 256 nats-server-*.tar.gz > SHA256SUMS
