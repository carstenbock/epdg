#!/bin/sh
# Assemble the root filesystem of the distroless ePDG image (ADR-0050).
# Runs in the build stage of docker/Dockerfile.
#
#   make-rootfs.sh <release-dir> <release-version> <rootfs-dir>
#
# The result contains the release with its bundled ERTS under /opt/epdg, the
# external programs the ePDG runs (epdg_exec), the shared libraries all of
# them need, and nothing else: no shell, no package manager.
set -eu

REL="$1"
VSN="$2"
ROOT="$3"
APP="$ROOT/opt/epdg"

# Programs started by epdg_exec. Keep in step with the callers of
# epdg_exec:run/2 and epdg_exec:cmd/1.
PROGRAMS="ip nft ethtool"

mkdir -p "$APP" "$ROOT/etc" "$ROOT/data"
install -d -m 1777 "$ROOT/tmp"
cp -a "$REL"/. "$APP"/

# Version-free paths, so the image entrypoint does not change with a bump.
ln -s "$(basename "$REL"/erts-*)" "$APP/erts"
[ -f "$APP/releases/$VSN/start.boot" ] || {
    echo "make-rootfs: no release $VSN in $REL" >&2; exit 1; }
ln -s "$VSN" "$APP/releases/current"

for p in $PROGRAMS; do
    src="$(command -v "$p")"
    install -D -m 0755 "$src" "$ROOT$src"
done

# Shared libraries: whatever the dynamic loader resolves for every ELF file
# of the release and for the programs above, plus the loader itself.
{
    find "$APP" -type f \( -name '*.so' -o -perm -u+x \)
    for p in $PROGRAMS; do command -v "$p"; done
} | while read -r f; do
    ldd "$f" 2>/dev/null || true
done | awk '$3 ~ /^\// { print $3 } $1 ~ /^\/lib\/ld-/ { print $1 }' | sort -u |
while read -r lib; do
    install -D -m 0755 "$lib" "$ROOT$lib"
done

# libsctp is not a link-time dependency: the inet driver opens it at run
# time when an SCTP socket is created (DRA_TRANSPORT=sctp).
install -D -m 0755 /usr/lib/libsctp.so.1 "$ROOT/usr/lib/libsctp.so.1"

install -m 0644 docker/erl_inetrc "$ROOT/etc/erl_inetrc"
echo 'root:x:0:0:root:/:/sbin/nologin' > "$ROOT/etc/passwd"
echo 'root:x:0:' > "$ROOT/etc/group"
