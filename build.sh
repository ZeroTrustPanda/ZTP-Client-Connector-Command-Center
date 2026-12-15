#!/usr/bin/env sh
# Builds every release binary into dist/, with checksums. Needs Go 1.24 or later; the
# program uses no third-party modules.
set -eu
cd "$(dirname "$0")"

name=ztp-client-connector-command-center
rm -rf dist
mkdir -p dist
export CGO_ENABLED=0

# GOOS/GOARCH and the suffix each file gets
for target in \
  "windows/amd64/windows-amd64.exe" \
  "windows/arm64/windows-arm64.exe" \
  "darwin/arm64/macos-arm64" \
  "darwin/amd64/macos-intel" \
  "linux/amd64/linux-amd64"
do
  os=${target%%/*}
  rest=${target#*/}
  arch=${rest%%/*}
  suffix=${rest#*/}
  echo "building $name-$suffix"
  GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w" -o "dist/$name-$suffix" .
done

cp "Start demo.bat" dist/
(cd dist && sha256sum "$name"-* > SHA256SUMS.txt)
echo "done: dist/"
