#!/bin/sh
# bunker installer — download the static binary and drop it in your PATH.
#
#   curl -fsSL https://raw.githubusercontent.com/wj1918/bunker/main/install.sh | sh
#   curl -fsSL …/install.sh | sh -s -- 0.3.0     # pin a version (default: latest)
#
# Downloads one static binary (no libc dependency, tokio backend, so it runs on
# any Linux kernel), verifies its SHA-256, and installs it to ~/.local/bin (or /usr/local/bin when
# run as root). No package manager, no root needed. With no config yet, it
# writes ~/.bunker/config.yaml (bunker init lan): DNS off as a normal user
# (--no-dns, port 53 needs root), on as root. An existing config is kept.
#
# Env: BUNKER_REPO (default wj1918/bunker), BUNKER_VERSION, BUNKER_BASE_URL,
#      BUNKER_CONFIG (write the config there), BUNKER_NO_INIT=1. POSIX sh.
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

case "$VERSION" in -h | --help) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;; esac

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

# ---- config: write one if there is none; never touch an existing one ----
# A normal user can't bind port 53, so the DNS server is written off
# (--no-dns); as root it is on. `lan`
# first; on a machine with no single LAN interface, `loopback`.
if [ -n "${BUNKER_CONFIG:-}" ]; then CONF="$BUNKER_CONFIG"; CARG="-c $BUNKER_CONFIG"
else CONF="${HOME:-~}/.bunker/config.yaml"; CARG=""; fi
if [ "$(id -u)" = 0 ]; then DNSARG=""; HOW="DNS server on (root)"
else DNSARG="--no-dns"; HOW="DNS server off: not root"; fi
MADE=""
if [ -e "$CONF" ]; then
	echo "bunker: keeping your config $CONF"
elif [ "${BUNKER_NO_INIT:-}" = 1 ]; then
	echo "bunker: no config written (BUNKER_NO_INIT=1)"
else
	for mode in lan loopback; do
		# shellcheck disable=SC2086 # CARG and DNSARG are word lists
		if out=$("$RUN" init "$mode" $DNSARG $CARG 2>&1); then MADE=$mode; break; fi
	done
	if [ -n "$MADE" ]; then echo "bunker: wrote $CONF ($MADE, $HOW)"
	else echo "bunker: warning: could not write a config; run '$RUN init lan' yourself. bunker said: $out"; fi
fi
CS=""; [ -n "$CARG" ] && CS=" -c $BUNKER_CONFIG"

echo
[ -e "$CONF" ] || echo "Config:    $RUN init lan$CS     # write $CONF (loopback|lan|custom)"
[ -n "$MADE" ] && [ -n "$DNSARG" ] && echo "DNS:       off; to serve DNS too, set dns.enabled: true in $CONF (port 53 needs root)"
echo "Check it:  $RUN dryrun$CS"
echo "Run it:    $RUN$CS              # runs $CONF"
