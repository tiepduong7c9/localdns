#!/bin/sh
# install.sh: download, verify and install the localdns agent (macOS, Linux).
#
#   curl -fsSL https://get.tiepduong.dev/localdns | sh
#
# Interactive by default: it asks for the join token (blank = approve this
# machine on the main node with a 6-digit code), the main node address
# (blank = find it on the LAN) and a name for this machine. On a machine that
# already runs the agent it offers an upgrade that keeps the settings.
#
# Non-interactive (scripts, no terminal):
#
#   curl -fsSL https://get.tiepduong.dev/localdns | sh -s -- --join-token 'ldj1-…' --server 192.168.1.220
#
# --approve joins by approval without asking for a token (it still needs a
# terminal: the approval is confirmed on this machine with y):
#
#   curl -fsSL https://get.tiepduong.dev/localdns | sh -s -- --approve --server 192.168.1.220
#
# Every argument except the script options below is passed to `localdns
# install` (--join-token, --server, --name, --mode, --ip, …); a value given
# as a flag or in the environment is not asked for.
#
# Script options:
#   --version vX.Y.Z   install this release (env LOCALDNS_VERSION; default:
#                      the release this script came from, else the latest).
#                      It picks the binary only: the questions are this
#                      script's. To test a pre-release, run that release's
#                      own script: <releases>/download/<tag>/install.sh
#   --yes, -y          ask nothing; use the defaults
#   --dry-run          download, verify and ask, then print the install
#                      command instead of running it (env LOCALDNS_DRY_RUN=1)
#
# Environment:
#   LOCALDNS_TOKEN, LOCALDNS_SERVER, LOCALDNS_NAME
#                        like --join-token, --server, --name
#
# For tests and mirrors:
#   LOCALDNS_BASE_URL    releases root (default
#                        https://github.com/tiepduong7c9/localdns/releases);
#                        files are fetched from <root>/latest/download/<file>
#                        or <root>/download/<version>/<file>; file:// works
#                        with curl
#   LOCALDNS_DOWNLOADER  curl or wget (default: curl if present)
#   LOCALDNS_AGENT_CONF  installed-agent check (default /etc/localdns/agent.conf)
#   LOCALDNS_TTY         read answers from this file instead of /dev/tty
#                        (a missing file means: no terminal)
#   LOCALDNS_HOSTNAME    use instead of `hostname` for the default name
#   LOCALDNS_DISCOVER_ARGS  extra arguments for `localdns discover`
#
# The download, the checksum check and discovery run as the calling user;
# only the final `localdns install` runs as root (through sudo when needed).
# Join by approval also runs in that root step: `localdns install --approve`
# shows the code, waits for the admin, asks on /dev/tty whether you approved
# that code, and only then saves the node key straight into the agent's state, so no credential passes through this script, a temp
# file or a command line.
set -eu

# The release workflow replaces "latest" with the tag it publishes, so
# releases/download/vX.Y.Z/install.sh installs vX.Y.Z.
default_version="latest"

short_url="https://get.tiepduong.dev/localdns"
base_url="${LOCALDNS_BASE_URL:-https://github.com/tiepduong7c9/localdns/releases}"
version="${LOCALDNS_VERSION:-$default_version}"
dry_run="${LOCALDNS_DRY_RUN:-0}"
downloader="${LOCALDNS_DOWNLOADER:-}"
agent_conf="${LOCALDNS_AGENT_CONF:-/etc/localdns/agent.conf}"
assume_yes=0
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

# Take the script's own options out of "$@"; keep everything else in order
# and note the values of the flags that replace a question.
flag_token="" flag_server="" flag_name=""
has_token=0 has_server=0 has_name=0 has_approve=0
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
	--yes | -y) assume_yes=1 ;;
	-approve | --approve)
		has_approve=1
		set -- "$@" "$arg"
		;;
	-join-token | --join-token | -server | --server | -name | --name)
		[ "$n" -gt 0 ] || die "$arg needs a value"
		val=$1
		shift
		n=$((n - 1))
		case $arg in
		*token) has_token=1 flag_token=$val ;;
		*server) has_server=1 flag_server=$val ;;
		*name) has_name=1 flag_name=$val ;;
		esac
		set -- "$@" "$arg" "$val"
		;;
	-join-token=* | --join-token=*) has_token=1 flag_token=${arg#*=} && set -- "$@" "$arg" ;;
	-server=* | --server=*) has_server=1 flag_server=${arg#*=} && set -- "$@" "$arg" ;;
	-name=* | --name=*) has_name=1 flag_name=${arg#*=} && set -- "$@" "$arg" ;;
	*) set -- "$@" "$arg" ;;
	esac
done
args_given=$#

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

# Values from the environment, unless the flag is there.
env_token="" env_server="" env_name=""
if [ "$has_token" = 0 ] && [ -n "${LOCALDNS_TOKEN:-}" ]; then
	env_token=$LOCALDNS_TOKEN has_token=1 flag_token=$LOCALDNS_TOKEN
fi
if [ "$has_server" = 0 ] && [ -n "${LOCALDNS_SERVER:-}" ]; then
	env_server=$LOCALDNS_SERVER has_server=1 flag_server=$LOCALDNS_SERVER
fi
if [ "$has_name" = 0 ] && [ -n "${LOCALDNS_NAME:-}" ]; then
	env_name=$LOCALDNS_NAME has_name=1 flag_name=$LOCALDNS_NAME
fi

# A terminal for questions (stdin is this script when piped into sh).
tty=0 tty_echo=0
if [ -n "${LOCALDNS_TTY+x}" ]; then
	if [ -f "$LOCALDNS_TTY" ] && [ -r "$LOCALDNS_TTY" ]; then
		exec 3<"$LOCALDNS_TTY"
		tty=1 tty_echo=1
	fi
elif (: </dev/tty) 2>/dev/null; then
	exec 3</dev/tty
	tty=1
fi
ask=0
if [ "$tty" = 1 ] && [ "$assume_yes" = 0 ]; then
	ask=1
fi

installed=0
if [ -e "$agent_conf" ]; then
	installed=1
fi
# What to do: upgrade (installed, nothing given), setup (not installed),
# or pass the arguments through (installed, reconfigure).
if [ "$installed" = 1 ]; then
	if [ "$args_given" = 0 ] && [ -z "$env_token$env_server$env_name" ]; then
		mode=upgrade
	else
		mode=pass
	fi
else
	mode=setup
	if [ "$has_token" = 0 ] && [ "$has_approve" = 0 ] && [ "$ask" = 0 ]; then
		die "a join token is needed and there is no terminal to ask for it.
Run it in a terminal (press Enter at the token question to approve this machine on the main node):
  curl -fsSL $short_url | sh
or give everything up front:
  curl -fsSL $short_url | sh -s -- --join-token 'ldj1-…' --server <main-node-IP> --name <name>
(or set LOCALDNS_TOKEN, LOCALDNS_SERVER, LOCALDNS_NAME). Join by approval needs a terminal.
On the main node, 'localdns server join-command' prints these with the token filled in."
	fi
fi
if [ "$has_token" = 1 ] && [ "$has_approve" = 1 ]; then
	die "use either a join token or --approve, not both"
fi
if [ "$has_approve" = 1 ] && [ "$tty" = 0 ]; then
	die "join by approval needs a terminal: you confirm the approval on this machine. Run it in a terminal, or use --join-token."
fi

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
# --version / LOCALDNS_VERSION picks the binary only; the questions are this
# script's. Point at the chosen release's own script (pre-release tests).
if [ "$default_version" != latest ] && [ "$version" != "$default_version" ]; then
	if [ "$version" = latest ]; then
		say "localdns: note: this is the $default_version install script; for the newest prompts use $base_url/latest/download/install.sh"
	else
		say "localdns: note: this is the $default_version install script; for the prompts of $version use $base_url/download/$version/install.sh"
	fi
fi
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
got_version=$("$bin" version 2>/dev/null </dev/null) || die "the downloaded binary does not run on this machine"
new_version=${got_version#localdns }
say "localdns: downloaded $got_version"

# prompt TEXT: ask on the terminal; the answer is in $reply.
prompt() {
	printf '%s ' "$1" >&2
	if ! IFS= read -r reply <&3; then
		[ -n "$reply" ] || {
			printf '\n' >&2
			die "no answer (end of input)"
		}
	fi
	if [ "$tty_echo" = 1 ]; then
		printf '%s\n' "$reply" >&2
	fi
	reply=$(printf '%s' "$reply" | sed "s/^[[:space:]\"']*//; s/[[:space:]\"']*\$//")
}

# A join token: ldj1-<52 base32>-<26 base32>.
check_token() {
	case $1 in
	ldj1-*-*) ;;
	*) return 1 ;;
	esac
	printf '%s\n' "$1" | grep -Eq '^ldj1-[a-z2-7]{52}-[a-z2-7]{26}$'
}

# The server's rules for a node name: sets $nm to the stored form, or
# returns 1 with the reason in $name_err.
check_name() {
	nm=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
	nm=${nm%.}
	case $nm in
	'') name_err="the name is empty" ;;
	localhost | localdns) name_err="\"$nm\" is reserved" ;;
	*.*) name_err="use one label without dots (e.g. ${nm%%.*}, not $nm)" ;;
	-* | *-) name_err="the name must not start or end with '-'" ;;
	*[!a-z0-9-]*) name_err="only letters, digits and '-' are allowed" ;;
	*)
		if [ "${#nm}" -gt 63 ]; then
			name_err="the name is longer than 63 characters"
		else
			return 0
		fi
		;;
	esac
	return 1
}

# The agent's default name: the hostname as one DNS label.
default_name() {
	h=${LOCALDNS_HOSTNAME:-$(hostname 2>/dev/null || uname -n)}
	h=$(printf '%s' "$h" | tr '[:upper:]' '[:lower:]' | cut -d. -f1 | tr '_ ' '--' |
		tr -cd 'a-z0-9-' | tr -s '-' | sed 's/^-*//; s/-*$//' | cut -c1-63 | sed 's/-*$//')
	case $h in
	localhost | localdns) h="" ;;
	esac
	printf '%s' "$h"
}

# check_server ADDR: host or host:port.
check_server() {
	case $1 in
	'' | *[!A-Za-z0-9.:-]* | :* | *:) return 1 ;;
	esac
}

# discover TOKEN: one discovery round; the API address is in $found. An
# empty TOKEN (join by approval) accepts the one main node that answers:
# the approval code confirms it.
discover() {
	found=""
	say "localdns: looking for the main node on the LAN (UDP broadcast, port 7054)…"
	if [ -n "$1" ]; then
		set -- --join-token "$1"
	else
		set -- --any
	fi
	# Word splitting of LOCALDNS_DISCOVER_ARGS is intended.
	# shellcheck disable=SC2086
	disc_out=$("$bin" discover "$@" --wait 3s ${LOCALDNS_DISCOVER_ARGS:-} </dev/null 2>&1) || true
	found=$(printf '%s\n' "$disc_out" | awk '/chosen/ { print $1; exit }')
	[ -n "$found" ]
}

summary=""
case $mode in
upgrade)
	if [ "$ask" = 1 ]; then
		prompt "Upgrade localdns to $new_version (keeps settings)? [Y/n]"
		case $reply in
		'' | [Yy] | [Yy][Ee][Ss]) ;;
		*)
			say "localdns: nothing changed."
			exit 0
			;;
		esac
	fi
	summary="upgrading the agent to $new_version (settings in $agent_conf kept)"
	;;
setup)
	# 1. Join token (discovery needs it to check the main node); blank =
	# join by approval: the root step shows a code to approve on the main node.
	approval=$has_approve
	if [ "$has_token" = 0 ] && [ "$has_approve" = 0 ]; then
		while :; do
			prompt "Join token [blank = approve on the main node]:"
			reply=$(printf '%s' "$reply" | tr '[:upper:]' '[:lower:]')
			if [ -z "$reply" ] || check_token "$reply"; then
				break
			fi
			say "  That is not a join token: it looks like ldj1-<52 letters/digits>-<26 letters/digits>." >&2
			say "  Leave it blank to approve this machine on the main node instead." >&2
		done
		if [ -z "$reply" ]; then
			approval=1
			set -- "$@" --approve
		else
			flag_token=$reply
			set -- "$@" --join-token "$reply"
		fi
	elif [ -n "$env_token" ]; then
		set -- "$@" --join-token "$env_token"
	fi

	# 2. Main node address.
	where=""
	if [ "$has_server" = 0 ] && [ "$ask" = 1 ]; then
		while :; do
			prompt "Main node address [blank = find it automatically]:"
			if [ -z "$reply" ] || check_server "$reply"; then
				break
			fi
			say "  Enter an IP address or host name, e.g. 192.168.1.220 (optionally :port)." >&2
		done
		if [ -n "$reply" ]; then
			set -- "$@" --server "$reply"
			where="main node $reply"
		elif discover "$flag_token"; then
			if [ "$approval" = 1 ]; then
				say "localdns: found a main node at ${found%:7053} (you confirm it with the approval code)."
			else
				say "localdns: found the main node at ${found%:7053} (certificate matches the token)."
			fi
			where="main node ${found%:7053} (found automatically; the agent finds it again if it moves)"
		else
			case $disc_out in
			*"no answers"*)
				say "localdns: no main node answered. Either it is not running, or this machine's firewall" >&2
				say "  drops the reply to a broadcast (firewalld on Fedora/RHEL does). Entering its IP avoids that." >&2
				;;
			*"several main nodes"*)
				say "localdns: several main nodes answered; enter the address of yours." >&2
				;;
			*)
				say "localdns: a main node answered, but its certificate does not match this join token" >&2
				say "  (a token from another main node, or the main node's certificate was renewed)." >&2
				;;
			esac
			while :; do
				if [ "$approval" = 1 ]; then
					prompt "Main node IP address:"
					[ -n "$reply" ] || {
						say "  Approval needs the main node: enter its IP address, e.g. 192.168.1.220." >&2
						continue
					}
				else
					prompt "Main node IP address [blank = install anyway; the agent keeps searching]:"
				fi
				if [ -z "$reply" ] || check_server "$reply"; then
					break
				fi
				say "  Enter an IP address or host name, e.g. 192.168.1.220 (optionally :port)." >&2
			done
			if [ -n "$reply" ]; then
				set -- "$@" --server "$reply"
				where="main node $reply"
			else
				where="main node not found yet (the agent keeps searching by broadcast)"
			fi
		fi
	elif [ "$has_server" = 1 ]; then
		[ -z "$env_server" ] || set -- "$@" --server "$env_server"
		where="main node $flag_server"
	else
		where="main node found by broadcast"
	fi

	# 3. Name.
	if [ "$has_name" = 0 ] && [ "$ask" = 1 ]; then
		def=$(default_name)
		while :; do
			if [ -n "$def" ]; then
				prompt "Name for this machine [$def]:"
				[ -n "$reply" ] || reply=$def
			else
				prompt "Name for this machine:"
			fi
			if check_name "$reply"; then
				break
			fi
			say "  $name_err." >&2
		done
		if [ "$nm" != "$def" ]; then
			set -- "$@" --name "$nm"
		fi
		shown_name=$nm
	elif [ "$has_name" = 1 ]; then
		[ -z "$env_name" ] || set -- "$@" --name "$env_name"
		shown_name=$flag_name
	else
		shown_name="$(default_name) (from the hostname)"
	fi
	summary="installing the agent $new_version as $shown_name, $where"
	if [ "$approval" = 1 ]; then
		summary="$summary; joining by approval (a code to approve on the main node comes next)"
	fi
	;;
pass)
	[ -z "$env_token" ] || set -- "$@" --join-token "$env_token"
	[ -z "$env_server" ] || set -- "$@" --server "$env_server"
	[ -z "$env_name" ] || set -- "$@" --name "$env_name"
	summary="re-installing the agent $new_version with the given settings"
	;;
esac

# quote WORD: print WORD quoted for a POSIX shell.
quote() {
	case $1 in
	'' | *[!A-Za-z0-9_./:=@%+,-]*) printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")" ;;
	*) printf '%s' "$1" ;;
	esac
}

say "localdns: $summary"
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
