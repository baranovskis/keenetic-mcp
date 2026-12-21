#!/bin/sh
# Builds the release archives into dist/: one per platform, and SHA256SUMS.
#
#   sh tools/release/build.sh v1.2.3
#
# The release workflow runs this on the tagged commit, and anyone can run it
# on the same commit to compare. Builds are CGO-free and -trimpath, with no
# build ID, and archive timestamps come from the commit, so two builds of one
# commit with one Go version give the same bytes. It needs GNU tar, coreutils
# and Info-ZIP zip, as on Linux.
set -eu

version=${1:?usage: build.sh vX.Y.Z}
case $version in
v[0-9]*.[0-9]*.[0-9]*) ;;
*)
	echo "build.sh: version must look like v1.2.3, got $version" >&2
	exit 2
	;;
esac
# Checked again here, as one string (a line-by-line grep would let a newline
# through): the name ends up in file names and in -ldflags.
case $version in
*[!0-9A-Za-z.+-]*)
	echo "build.sh: version may hold only letters, digits, '.', '+' and '-'" >&2
	exit 2
	;;
esac

epoch=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
# zip stores local time, so the same epoch gives other bytes in another zone.
export TZ=UTC
targets="linux/amd64 linux/arm64 windows/amd64 windows/arm64 darwin/amd64 darwin/arm64 freebsd/amd64 freebsd/arm64"

rm -rf dist
mkdir dist
for target in $targets; do
	os=${target%/*}
	arch=${target#*/}
	name=keenetic-mcp_${version}_${os}_${arch}
	dir=dist/$name
	exe=keenetic-mcp
	if [ "$os" = windows ]; then
		exe=keenetic-mcp.exe
	fi
	echo ">> $name"
	mkdir "$dir"
	CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath \
		-ldflags "-s -w -buildid= -X main.version=$version" \
		-o "$dir/$exe" ./cmd/keenetic-mcp
	cp LICENSE README.md SECURITY.md "$dir/"
	find "$dir" -exec touch -h -d "@$epoch" {} +
	if [ "$os" = windows ]; then
		(cd dist && find "$name" | LC_ALL=C sort | zip -q -X -@ "$name.zip")
	else
		tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
			-C dist -cf - "$name" | gzip -n -9 >"dist/$name.tar.gz"
	fi
	rm -rf "$dir"
done

(cd dist && sha256sum keenetic-mcp_* >SHA256SUMS)
echo ">> dist/SHA256SUMS"
cat dist/SHA256SUMS
