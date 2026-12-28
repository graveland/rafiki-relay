#!/bin/bash
# release.sh <tag>: build the binaries of a release into dist/ and sign the list of them with the SSH
# key in $SIGNING_KEY. The list names the release, so an old one cannot be passed off as a new one.
set -euo pipefail
tag=${1:?usage: release.sh <tag>}
: "${SIGNING_KEY:?}"
rm -rf dist
mkdir dist
for arch in amd64 arm64; do
	CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags="-s -w -X main.version=$tag" -o "dist/rafiki-relay_linux_$arch" .
done
cd dist
{ echo "rafiki-relay $tag"; sha256sum rafiki-relay_linux_*; } > release.txt
key=$(mktemp)
trap 'rm -f "$key"' EXIT
printf '%s\n' "$SIGNING_KEY" > "$key"
ssh-keygen -q -Y sign -f "$key" -n rafiki-relay-release release.txt
