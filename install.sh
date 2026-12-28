#!/bin/sh
# install.sh: download, verify and install the localdns agent (macOS, Linux).
#
#   curl -fsSL https://github.com/tiepduong7c9/localdns/releases/latest/download/install.sh \
#     | sh -s -- --join-token 'ldj1-…' --server 192.168.1.220
#
# Every argument except the two below is passed to `localdns install`
# (--join-token, --server, --name, --mode, --ip, …). With no arguments on a
# machine that already runs the agent, it upgrades the binary and keeps the
# existing /etc/localdns/agent.conf.
#
# Script options:
#   --version vX.Y.Z   install this release (env LOCALDNS_VERSION; default:
#                      the release this script came from, else the latest)
#   --dry-run          download and verify, then print the install command
#                      instead of running it (env LOCALDNS_DRY_RUN=1)
#
# Environment for testing and mirrors:
#   LOCALDNS_BASE_URL    releases root (default
#                        https://github.com/tiepduong7c9/localdns/releases);
#                        files are fetched from <root>/latest/download/<file>
#                        or <root>/download/<version>/<file>; file:// works
#                        with curl
#   LOCALDNS_DOWNLOADER  curl or wget (default: curl if present)
#   LOCALDNS_AGENT_CONF  agent config checked for a no-argument upgrade
#                        (default /etc/localdns/agent.conf)
#
# The download and the checksum check run as the calling user; only the
# final `localdns install` runs as root (through sudo when needed).
set -eu

# The release workflow replaces "latest" with the tag it publishes, so
# releases/download/vX.Y.Z/install.sh installs vX.Y.Z.
default_version="latest"

base_url="${LOCALDNS_BASE_URL:-https://github.com/tiepduong7c9/localdns/releases}"
version="${LOCALDNS_VERSION:-$default_version}"
dry_run="${LOCALDNS_DRY_RUN:-0}"
downloader="${LOCALDNS_DOWNLOADER:-}"
agent_conf="${LOCALDNS_AGENT_CONF:-/etc/localdns/agent.conf}"
tmp=""

say() { printf '%s\n' "$*"; }
die() {
	printf 'localdns install.sh: error: %s\n' "$*" >&2
	exit 1
}
cleanup() {
	if [ -n "$tmp" ] && [ -d "$tmp" ]; then
		rm -rf "$tmp"
	fi
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

# Take the script's own options out of "$@"; keep everything else in order.
n=$#
while [ "$n" -gt 0 ]; do
	arg=$1
	shift
	n=$((n - 1))
	case $arg in
	--version)
		[ "$n" -gt 0 ] || die "--version needs a value, e.g. --version v0.2.0"
		version=$1
		shift
		n=$((n - 1))
		;;
	--version=*) version=${arg#*=} ;;
	--dry-run) dry_run=1 ;;
	*) set -- "$@" "$arg" ;;
	esac
done

case $dry_run in
1 | true | yes) dry_run=1 ;;
*) dry_run=0 ;;
esac

case $version in
latest) ;;
v[0-9]*.[0-9]*.[0-9]*) ;;
[0-9]*.[0-9]*.[0-9]*) version="v$version" ;;
*) die "unsupported version \"$version\" (use latest or vX.Y.Z)" ;;
esac

# Platform.
os=$(uname -s)
case $os in
Darwin) os=darwin ;;
Linux) os=linux ;;
*) die "unsupported OS \"$os\": localdns supports macOS and Linux (Windows is not supported yet)" ;;
esac
arch=$(uname -m)
case $arch in
x86_64 | amd64) arch=amd64 ;;
arm64 | aarch64) arch=arm64 ;;
*) die "unsupported CPU architecture \"$arch\": localdns supports amd64 (x86_64) and arm64 (aarch64)" ;;
esac
# A shell running under Rosetta reports x86_64 on Apple silicon.
if [ "$os" = darwin ] && [ "$arch" = amd64 ] &&
	[ "$(sysctl -n hw.optional.arm64 2>/dev/null || true)" = 1 ]; then
	arch=arm64
fi

# Root for the final step: check now, before downloading anything.
sudo=""
if [ "$dry_run" = 0 ] && [ "$(id -u)" != 0 ]; then
	if command -v sudo >/dev/null 2>&1; then
		sudo=1
	else
		die "installing needs root and sudo was not found; run this script as root"
	fi
fi

# An upgrade (no arguments) needs an existing agent config.
if [ "$#" = 0 ] && [ "$dry_run" = 0 ] && [ ! -e "$agent_conf" ]; then
	die "no agent is installed here ($agent_conf not found); pass --join-token 'ldj1-…' (get it with: sudo localdns server join-command)"
fi

# Tools.
if [ -z "$downloader" ]; then
	if command -v curl >/dev/null 2>&1; then
		downloader=curl
	elif command -v wget >/dev/null 2>&1; then
		downloader=wget
	else
		die "neither curl nor wget was found; install one of them"
	fi
fi
case $downloader in
curl | wget) command -v "$downloader" >/dev/null 2>&1 || die "$downloader was not found" ;;
*) die "LOCALDNS_DOWNLOADER must be curl or wget" ;;
esac
command -v tar >/dev/null 2>&1 || die "tar was not found"
if command -v sha256sum >/dev/null 2>&1; then
	sha256() { sha256sum "$1" | awk '{print $1}'; }
elif command -v shasum >/dev/null 2>&1; then
	sha256() { shasum -a 256 "$1" | awk '{print $1}'; }
else
	die "no SHA-256 tool found (need sha256sum or shasum)"
fi

# fetch URL FILE
fetch() {
	if [ "$downloader" = curl ]; then
		curl -fsSL --proto '=https,http,file' --retry 2 -o "$2" "$1"
	else
		wget -q -O "$2" "$1"
	fi || die "download failed: $1"
}

if [ "$version" = latest ]; then
	url="$base_url/latest/download"
else
	url="$base_url/download/$version"
fi

tmp=$(mktemp -d 2>/dev/null || mktemp -d -t localdns)
[ -d "$tmp" ] || die "could not create a temporary directory"

say "localdns: fetching $version for $os/$arch from $url"
fetch "$url/SHA256SUMS" "$tmp/SHA256SUMS"

# The tarball name carries the version: localdns_0.2.0_linux_amd64.tar.gz.
suffix="_${os}_${arch}.tar.gz"
if [ "$version" = latest ]; then
	tarball=$(awk -v s="$suffix" '
		index($2, "localdns_") == 1 && length($2) > length(s) &&
		substr($2, length($2) - length(s) + 1) == s { print $2; exit }' "$tmp/SHA256SUMS")
	[ -n "$tarball" ] || die "the latest release has no build for $os/$arch (not listed in SHA256SUMS)"
else
	tarball="localdns_${version#v}${suffix}"
fi
want=$(awk -v f="$tarball" '$2 == f || $2 == "*" f { print $1; exit }' "$tmp/SHA256SUMS")
[ -n "$want" ] || die "SHA256SUMS of $version has no entry for $tarball"

fetch "$url/$tarball" "$tmp/$tarball"
got=$(sha256 "$tmp/$tarball")
if [ "$got" != "$want" ]; then
	die "checksum mismatch for $tarball: expected $want, got $got; nothing was installed"
fi
say "localdns: verified $tarball (sha256 $got)"

mkdir "$tmp/x"
tar -xzf "$tmp/$tarball" -C "$tmp/x" localdns || die "could not extract $tarball"
bin="$tmp/x/localdns"
[ -f "$bin" ] || die "$tarball has no localdns binary"
chmod 755 "$bin"
if [ "$os" = darwin ] && command -v xattr >/dev/null 2>&1; then
	xattr -d com.apple.quarantine "$bin" 2>/dev/null || true
fi
got_version=$("$bin" version 2>/dev/null) || die "the downloaded binary does not run on this machine"
say "localdns: downloaded $got_version"

# quote WORD: print WORD quoted for a POSIX shell.
quote() {
	case $1 in
	'' | *[!A-Za-z0-9_./:=@%+,-]*) printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")" ;;
	*) printf '%s' "$1" ;;
	esac
}

if [ "$dry_run" = 1 ]; then
	cmd="localdns install"
	for a in "$@"; do
		cmd="$cmd $(quote "$a")"
	done
	say "localdns: dry run: would run as root: $cmd"
	exit 0
fi

if [ -n "$sudo" ]; then
	say "localdns: running localdns install with sudo"
	sudo "$bin" install "$@" </dev/null
else
	say "localdns: running localdns install"
	"$bin" install "$@" </dev/null
fi
