#!/bin/sh
# bunker installer — download the static binary and drop it in your PATH.
#
#   curl -fsSL https://raw.githubusercontent.com/wj1918/bunker/main/install.sh | sh
#   curl -fsSL …/install.sh | sh -s -- 0.3.0     # pin a version (default: latest)
#
# Downloads one static binary (no libc dependency, tokio backend, so it runs on
# any Linux kernel), verifies its SHA-256, and installs it to ~/.local/bin (or
# /usr/local/bin when run as root). It installs the binary only — run
# `bunker init` yourself afterwards to create a config.
#
# Env: BUNKER_REPO (default wj1918/bunker), BUNKER_VERSION, BUNKER_BASE_URL. POSIX sh.
set -eu

REPO="${BUNKER_REPO:-wj1918/bunker}"
VERSION="${1:-${BUNKER_VERSION:-latest}}"
SUMS=SHA256SUMS.txt

die() { echo "bunker-install: $*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
fetch() { # url dest [--progress]
	if have curl; then
		if [ "${3:-}" = --progress ] && [ -t 2 ]; then curl -fL --progress-bar -o "$2" "$1"
		else curl -fsSL -o "$2" "$1"; fi
	elif have wget; then
		if [ "${3:-}" = --progress ] && [ -t 2 ]; then wget -q --show-progress -O "$2" "$1"
		else wget -qO "$2" "$1"; fi
	else die "need curl or wget"; fi
}

case "$VERSION" in -h | --help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;; esac

# ---- platform (one static binary, so OS+arch is all we need) ----
[ "$(uname -s)" = Linux ] || die "Linux only (this is $(uname -s))"
case "$(uname -m)" in
	x86_64 | amd64) : ;;
	*) die "unsupported CPU $(uname -m) — only x86_64 is published for now" ;;
esac

# ---- release URL (BUNKER_BASE_URL overrides it, e.g. a local test mirror) ----
if [ -n "${BUNKER_BASE_URL:-}" ]; then
	BASE="$BUNKER_BASE_URL"
elif [ "$VERSION" = latest ]; then
	BASE="https://github.com/$REPO/releases/latest/download"
else
	case "$VERSION" in v*) TAG="$VERSION" ;; *) TAG="v$VERSION" ;; esac
	BASE="https://github.com/$REPO/releases/download/$TAG"
fi

# ---- install dir: your own bin (no root); system-wide only if already root ----
if [ "$(id -u)" = 0 ]; then DIR=/usr/local/bin; else DIR="$HOME/.local/bin"; fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

# The release asset name carries the version (bunker-vX.Y.Z-linux-x86_64), so we
# read it from the checksum file rather than guessing it. For `latest`, the
# generic releases/latest/download/ path serves whatever the newest release holds.
echo "bunker: fetching checksums from $REPO ($VERSION) ..."
fetch "$BASE/$SUMS" "$TMP/$SUMS" || die "download failed: $BASE/$SUMS"

ASSET=$(awk '{print $2}' "$TMP/$SUMS" | sed 's/^\*//' | grep -E 'bunker-.*-linux-x86_64$' | head -1)
[ -n "$ASSET" ] || die "no Linux x86_64 asset listed in $SUMS — is a Linux build published for this release?"

echo "bunker: downloading $ASSET ..."
fetch "$BASE/$ASSET" "$TMP/$ASSET" --progress || die "download failed: $BASE/$ASSET"

echo "bunker: verifying SHA-256 ..."
line=$(awk -v f="$ASSET" '$2 == f || $2 == "*"f' "$TMP/$SUMS")
[ -n "$line" ] || die "no $SUMS entry for $ASSET"
( cd "$TMP" && printf '%s\n' "$line" | sed 's/\*//' | sha256sum -c - ) >/dev/null 2>&1 \
	|| die "checksum verification FAILED for $ASSET — not installing"

mkdir -p "$DIR"
install -m 755 "$TMP/$ASSET" "$DIR/bunker"
echo "bunker: installed $DIR/bunker"
"$DIR/bunker" --version 2>/dev/null || true

# Always show the full path to the binary we just installed, so the commands
# work whether or not $DIR is on PATH.
RUN="$DIR/bunker"
case ":$PATH:" in
	*":$DIR:"*) ;;
	*) echo "note: $DIR is not on your PATH — add it:  export PATH=\"$DIR:\$PATH\"" ;;
esac

# No config is written — create one yourself with `bunker init`.
CONF="${HOME:-~}/.bunker/config.yaml"
echo
echo "Config:    $RUN init     # write $CONF (loopback|lan|custom)"
echo "Check it:  $RUN dryrun"
echo "Run it:    $RUN              # runs $CONF (or: $RUN -c FILE)"
