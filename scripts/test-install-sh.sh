#!/usr/bin/env bash
# Tests install.sh against a fake release in a temp dir, in dry-run mode:
# nothing is installed and no root is needed.
#
#   scripts/test-install-sh.sh            run with sh (and dash if present)
#   LOCALDNS_TEST_HTTP=1 scripts/…        also serve the fake release over
#                                         HTTP (python3) and fetch with wget
#                                         and curl
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
server_pid=""
main_pid=""
cleanup() {
	if [ -n "$server_pid" ]; then kill "$server_pid" 2>/dev/null || true; fi
	if [ -n "$main_pid" ]; then kill "$main_pid" 2>/dev/null || true; fi
	rm -rf "$work"
}
trap cleanup EXIT

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$(uname -m)" in
x86_64 | amd64) arch=amd64 ;;
arm64 | aarch64) arch=arm64 ;;
*) fail "unsupported test machine $(uname -m)" ;;
esac
if [ "$os" = darwin ] && [ "$arch" = amd64 ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null || true)" = 1 ]; then
	arch=arm64
fi

# Fake releases: v9.9.8 (older) and v9.9.9 (latest), laid out like GitHub:
# <root>/download/<tag>/<file> and <root>/latest/download/<file>.
root="$work/releases"
build_release() {
	local tag="$1" dir="$root/download/$1"
	local name="localdns_${tag#v}_${os}_${arch}"
	mkdir -p "$dir" "$work/build/$name"
	(cd "$repo" && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$tag" \
		-o "$work/build/$name/localdns" ./cmd/localdns)
	cp "$repo/LICENSE" "$repo/README.md" "$work/build/$name/"
	tar -C "$work/build/$name" -czf "$dir/$name.tar.gz" localdns LICENSE README.md
	# A build for another platform, so the script has to pick the right line.
	printf 'other' >"$dir/localdns_${tag#v}_plan9_mips.tar.gz"
	(cd "$dir" && if command -v sha256sum >/dev/null; then sha256sum ./*.tar.gz; else shasum -a 256 ./*.tar.gz; fi |
		sed 's#  \./#  #' >SHA256SUMS)
	stamp "$tag" "$dir/install.sh"
}
# stamp TAG OUT: the release workflow's version substitution.
stamp() {
	sed "s/^default_version=\"latest\"\$/default_version=\"$1\"/" "$repo/install.sh" >"$2"
	grep -q "^default_version=\"$1\"\$" "$2" || fail "stamping $1 into install.sh"
}
build_release v9.9.8
build_release v9.9.9
mkdir -p "$root/latest"
cp -R "$root/download/v9.9.9" "$root/latest/download"

token='ldj1-AAAA BBBB'"'"'x'

# Defaults for every run: no terminal (questions impossible) and an agent
# already installed (no arguments = upgrade). Tests override them.
export LOCALDNS_TTY="$work/no-tty"
export LOCALDNS_AGENT_CONF="$work/agent.conf"
touch "$LOCALDNS_AGENT_CONF"
none_conf="$work/none/agent.conf"
shells=(sh)
command -v dash >/dev/null && shells+=(dash)
command -v bash >/dev/null && shells+=(bash)
command -v zsh >/dev/null && shells+=(zsh)

# run SHELL SCRIPT ARGS…: run install.sh like `curl … | sh -s -- ARGS`.
run() {
	local shell="$1" script="$2"
	shift 2
	if [ "$shell" = zsh ]; then
		zsh --emulate sh -s -- "$@" <"$script"
	else
		"$shell" -s -- "$@" <"$script"
	fi
}

for shell in "${shells[@]}"; do
	echo "== $shell: latest, extra args passed through, --version/--dry-run consumed"
	out="$(LOCALDNS_BASE_URL="file://$root" run "$shell" "$repo/install.sh" \
		--join-token "$token" --dry-run --server 192.168.1.220 --name 'my box' 2>&1)" || fail "$shell latest: $out"
	echo "$out"
	grep -q "verified localdns_9.9.9_${os}_${arch}.tar.gz" <<<"$out" || fail "$shell: latest not verified"
	grep -q "downloaded localdns v9.9.9" <<<"$out" || fail "$shell: wrong binary"
	grep -qF "would run as root: localdns install --join-token 'ldj1-AAAA BBBB'\\''x' --server 192.168.1.220 --name 'my box'" <<<"$out" ||
		fail "$shell: args not passed through intact"

	echo "== $shell: --version v9.9.8 and LOCALDNS_VERSION"
	out="$(LOCALDNS_BASE_URL="file://$root" run "$shell" "$repo/install.sh" --version v9.9.8 --dry-run 2>&1)" || fail "$out"
	grep -q "downloaded localdns v9.9.8" <<<"$out" || fail "$shell: --version ignored: $out"
	grep -q "would run as root: localdns install\$" <<<"$out" || fail "$shell: no-arg upgrade command: $out"
	out="$(LOCALDNS_BASE_URL="file://$root" LOCALDNS_VERSION=9.9.8 LOCALDNS_DRY_RUN=1 run "$shell" "$repo/install.sh" 2>&1)" || fail "$out"
	grep -q "downloaded localdns v9.9.8" <<<"$out" || fail "$shell: LOCALDNS_VERSION ignored: $out"

	echo "== $shell: stamped release script installs its own version"
	out="$(LOCALDNS_BASE_URL="file://$root" run "$shell" "$root/download/v9.9.8/install.sh" --dry-run 2>&1)" || fail "$out"
	grep -q "downloaded localdns v9.9.8" <<<"$out" || fail "$shell: stamped version ignored: $out"
	if grep -q "note: this is the" <<<"$out"; then fail "$shell: note for the script's own version: $out"; fi

	echo "== $shell: a stamped script asked for another release points at that release's script"
	out="$(LOCALDNS_BASE_URL="file://$root" LOCALDNS_VERSION=v9.9.9 run "$shell" "$root/download/v9.9.8/install.sh" --dry-run 2>&1)" || fail "$out"
	grep -q "downloaded localdns v9.9.9" <<<"$out" || fail "$shell: LOCALDNS_VERSION ignored: $out"
	grep -qF "note: this is the v9.9.8 install script; for the prompts of v9.9.9 use file://$root/download/v9.9.9/install.sh" <<<"$out" ||
		fail "$shell: no note about the other release's script: $out"
	out="$(LOCALDNS_BASE_URL="file://$root" run "$shell" "$root/download/v9.9.8/install.sh" --version latest --dry-run 2>&1)" || fail "$out"
	grep -qF "note: this is the v9.9.8 install script; for the newest prompts use file://$root/latest/download/install.sh" <<<"$out" ||
		fail "$shell: no note for latest: $out"

	echo "== $shell: errors"
	if out="$(LOCALDNS_BASE_URL="file://$root" run "$shell" "$repo/install.sh" --version v1.0.0 --dry-run 2>&1)"; then
		fail "$shell: missing release succeeded"
	fi
	grep -q "download failed" <<<"$out" || fail "$shell: missing release message: $out"
	if out="$(LOCALDNS_BASE_URL="file://$root" run "$shell" "$repo/install.sh" --version banana --dry-run 2>&1)"; then
		fail "$shell: bad version accepted"
	fi
	grep -q 'unsupported version "banana"' <<<"$out" || fail "$shell: bad version message: $out"
	if out="$(LOCALDNS_BASE_URL="file://$root" run "$shell" "$repo/install.sh" --version 2>&1)"; then
		fail "$shell: --version without value accepted"
	fi
	echo "ok"
done

# ---- interactive runs: answers come from a file (LOCALDNS_TTY) ----

# A well-formed join token that no server knows.
fake_tok="ldj1-$(printf 'a%.0s' $(seq 52))-$(printf 'b%.0s' $(seq 26))"
# ask NAME ANSWERS… : write the answers file for one run.
answers() {
	local f="$work/answers-$1"
	shift
	printf '%s\n' "$@" >"$f"
	echo "$f"
}
# irun ANSWERS-FILE ARGS…: a fresh machine, answers from the file.
irun() {
	local f="$1"
	shift
	LOCALDNS_TTY="$f" LOCALDNS_AGENT_CONF="$none_conf" LOCALDNS_BASE_URL="file://$root" \
		LOCALDNS_HOSTNAME="Tiep's MacBook_Pro.local" sh -s -- --dry-run "$@" <"$repo/install.sh" 2>&1
}
expect() { grep -qF -- "$1" <<<"$out" || fail "$2: missing \"$1\" in:
$out"; }
reject() { if grep -qF -- "$1" <<<"$out"; then fail "$2: unexpected \"$1\" in:
$out"; fi; }

echo "== interactive: bad token re-asked, address typed, default name"
out="$(irun "$(answers a1 'nope' "'$fake_tok'" '192.168.1.220' '')")" || fail "a1: $out"
echo "$out"
expect "That is not a join token" a1
expect "Name for this machine [tieps-macbook-pro]:" a1
expect "installing the agent v9.9.9 as tieps-macbook-pro, main node 192.168.1.220" a1
expect "would run as root: localdns install --join-token $fake_tok --server 192.168.1.220" a1
reject "--name" a1

echo "== interactive: names re-asked until valid"
out="$(irun "$(answers a2 "$fake_tok" '10.0.0.5:7053' 'localhost' 'my.box' '-x' 'b@d' 'My-Box')")" || fail "a2: $out"
echo "$out"
expect '"localhost" is reserved' a2
expect "use one label without dots (e.g. my, not my.box)" a2
expect "must not start or end with '-'" a2
expect "only letters, digits and '-' are allowed" a2
expect "would run as root: localdns install --join-token $fake_tok --server 10.0.0.5:7053 --name my-box" a2

echo "== interactive: bad address re-asked"
out="$(irun "$(answers a3 "$fake_tok" 'http://x' '192.168.1.220' 'box')")" || fail "a3: $out"
expect "Enter an IP address or host name" a3
expect "--server 192.168.1.220 --name box" a3

echo "== interactive: discovery finds nothing → ask for the IP"
out="$(LOCALDNS_DISCOVER_ARGS="--target 127.0.0.1:9 --wait 300ms" irun "$(answers a4 "$fake_tok" '' '192.168.1.9' '')")" || fail "a4: $out"
echo "$out"
expect "looking for the main node on the LAN" a4
expect "no main node answered" a4
expect "firewalld on Fedora/RHEL" a4
expect "Main node IP address [blank = install anyway; the agent keeps searching]:" a4
expect "--join-token $fake_tok --server 192.168.1.9" a4
out="$(LOCALDNS_DISCOVER_ARGS="--target 127.0.0.1:9 --wait 300ms" irun "$(answers a5 "$fake_tok" '' '' '')")" || fail "a5: $out"
expect "main node not found yet (the agent keeps searching by broadcast)" a5
expect "would run as root: localdns install --join-token $fake_tok" a5
reject "--server" a5

echo "== interactive: discovery finds a real main node on loopback"
bin="$work/build/localdns_9.9.9_${os}_${arch}/localdns"
data="$work/main-node"
mkdir -p "$data"
api_port=17953
disc_port=17954
printf 'listen = "127.0.0.1:%s"\ndiscovery = "127.0.0.1:%s"\nregister_self = false\n' "$api_port" "$disc_port" >"$data/server.conf"
"$bin" server --data-dir "$data" >"$work/main-node.log" 2>&1 &
main_pid=$!
for _ in $(seq 50); do
	[ -s "$data/join.token" ] && break
	sleep 0.1
done
real_tok="$("$bin" server token --data-dir "$data")" || fail "server token: $(cat "$work/main-node.log")"
out="$(LOCALDNS_DISCOVER_ARGS="--target 127.0.0.1:$disc_port --wait 500ms" irun "$(answers a6 "$real_tok" '' 'lab')")" || fail "a6: $out"
echo "$out"
expect "found the main node at 127.0.0.1:$api_port (certificate matches the token)" a6
expect "would run as root: localdns install --join-token $real_tok --name lab" a6
reject "--server" a6
out="$(LOCALDNS_DISCOVER_ARGS="--target 127.0.0.1:$disc_port --wait 500ms" irun "$(answers a7 "$fake_tok" '' '' '')")" || fail "a7: $out"
expect "its certificate does not match this join token" a7

echo "== approval: blank token, discovery finds the real main node without a token"
out="$(LOCALDNS_DISCOVER_ARGS="--target 127.0.0.1:$disc_port --wait 500ms" irun "$(answers b2 '' '' 'lab')")" || fail "b2: $out"
echo "$out"
expect "Join token [blank = approve on the main node]:" b2
expect "found a main node at 127.0.0.1:$api_port (you confirm it with the approval code)" b2
expect "joining by approval (a code to approve on the main node comes next)" b2
expect "would run as root: localdns install --approve --name lab" b2
reject "--server" b2
reject "--join-token" b2

echo "== approval: the installed binary shows the code; the admin approves it on the real main node"
# Not dry-run: `localdns join` is the approval step of the root install
# without the service (no root needed), run against the loopback main node.
appr_state="$work/approval-state"
appr_out="$work/approval.out"
printf 'y\n' >"$work/confirm-yes"
(LOCALDNS_TTY="$work/confirm-yes" "$bin" join --state-dir "$appr_state" --server "127.0.0.1:$api_port" --name lab --ip 192.168.1.70 >"$appr_out" 2>&1) &
appr_pid=$!
code=""
for _ in $(seq 100); do
	code="$(sed -n 's/.*Code: \([0-9][0-9][0-9]-[0-9][0-9][0-9]\).*/\1/p' "$appr_out" | head -n 1)"
	[ -n "$code" ] && break
	sleep 0.1
done
[ -n "$code" ] || fail "no code shown: $(cat "$appr_out")"
out="$("$bin" pending --server "127.0.0.1:$api_port" --data-dir "$data")" || fail "pending: $out"
expect "$code" pending
out="$("$bin" approve "$code" --server "127.0.0.1:$api_port" --data-dir "$data")" || fail "approve: $out"
expect "Approved $code: lab.lan" approve
wait "$appr_pid" || fail "approval step failed: $(cat "$appr_out")"
grep -q "Did you approve code $code on your main node? \[y/N\]" "$appr_out" || fail "no confirmation question: $(cat "$appr_out")"
grep -q "Approved as lab.lan" "$appr_out" || fail "approval output: $(cat "$appr_out")"
grep -q '"pinned_fp"' "$appr_state/agent.json" || fail "agent.json has no pin"

echo "== approval: answering n on the new machine pins and saves nothing"
nope_state="$work/approval-nope"
printf 'n\n' >"$work/confirm-no"
(LOCALDNS_TTY="$work/confirm-no" "$bin" join --state-dir "$nope_state" --server "127.0.0.1:$api_port" --name nope --ip 192.168.1.71 >"$appr_out" 2>&1) &
appr_pid=$!
code=""
for _ in $(seq 100); do
	code="$(sed -n 's/.*Code: \([0-9][0-9][0-9]-[0-9][0-9][0-9]\).*/\1/p' "$appr_out" | head -n 1)"
	[ -n "$code" ] && break
	sleep 0.1
done
[ -n "$code" ] || fail "no code shown: $(cat "$appr_out")"
out="$("$bin" approve "$code" --server "127.0.0.1:$api_port" --data-dir "$data")" || fail "approve: $out"
if wait "$appr_pid"; then fail "unconfirmed join succeeded: $(cat "$appr_out")"; fi
grep -q "Not confirmed: nothing was pinned, saved or installed." "$appr_out" || fail "no refusal: $(cat "$appr_out")"
grep -q "fake main node at 127.0.0.1:$api_port (certificate fingerprint" "$appr_out" || fail "no warning: $(cat "$appr_out")"
[ ! -e "$nope_state/agent.json" ] || fail "agent.json written after n"
out="$("$bin" nodes ls --server "127.0.0.1:$api_port" --data-dir "$data")" || fail "nodes ls: $out"
reject "nope" nodes
echo "ok"
kill "$main_pid" 2>/dev/null || true
wait "$main_pid" 2>/dev/null || true
main_pid=""

echo "== approval: blank token, typed address"
out="$(irun "$(answers b1 '' '192.168.1.220' '')")" || fail "b1: $out"
expect "would run as root: localdns install --approve --server 192.168.1.220" b1
reject "--join-token" b1

echo "== approval: discovery finds nothing → the address is required"
out="$(LOCALDNS_DISCOVER_ARGS="--target 127.0.0.1:9 --wait 300ms" irun "$(answers b3 '' '' '' '192.168.1.9' '')")" || fail "b3: $out"
expect "no main node answered" b3
expect "Approval needs the main node: enter its IP address" b3
expect "would run as root: localdns install --approve --server 192.168.1.9" b3

echo "== approval: --approve as a flag (terminal, no questions), not without a terminal, not with a token"
: >"$work/empty"
out="$(LOCALDNS_TTY="$work/empty" LOCALDNS_BASE_URL="file://$root" LOCALDNS_AGENT_CONF="$none_conf" sh -s -- --dry-run --yes --approve --server 192.168.1.220 <"$repo/install.sh" 2>&1)" || fail "b4: $out"
expect "would run as root: localdns install --approve --server 192.168.1.220" b4
if out="$(LOCALDNS_BASE_URL="file://$root" LOCALDNS_AGENT_CONF="$none_conf" sh -s -- --dry-run --approve --server 192.168.1.220 <"$repo/install.sh" 2>&1)"; then
	fail "b7: --approve without a terminal succeeded"
fi
expect "join by approval needs a terminal" b7
reject "fetching" b7
if out="$(LOCALDNS_BASE_URL="file://$root" LOCALDNS_AGENT_CONF="$none_conf" sh -s -- --dry-run --approve --join-token "$fake_tok" <"$repo/install.sh" 2>&1)"; then
	fail "b5: --approve with a token succeeded"
fi
expect "use either a join token or --approve" b5

echo "== a token answer is re-asked if malformed, with the approval hint"
out="$(irun "$(answers b6 'nope' '' '192.168.1.220' '')")" || fail "b6: $out"
expect "Leave it blank to approve this machine on the main node instead." b6
expect "localdns install --approve --server 192.168.1.220" b6

echo "== flags and environment skip their questions"
out="$(irun "$(answers a8 '')" --join-token "$fake_tok" --server 192.168.1.220)" || fail "a8: $out"
expect "Name for this machine [tieps-macbook-pro]:" a8
reject "Join token" a8
reject "Main node address" a8
: >"$work/empty"
out="$(LOCALDNS_TOKEN="$fake_tok" LOCALDNS_SERVER=192.168.1.220 LOCALDNS_NAME=envbox irun "$work/empty")" || fail "a9: $out"
expect "would run as root: localdns install --join-token $fake_tok --server 192.168.1.220 --name envbox" a9
out="$(irun "$work/empty" --yes --join-token "$fake_tok")" || fail "a10: $out"
expect "as tieps-macbook-pro (from the hostname), main node found by broadcast" a10

echo "== end of input while asking"
if out="$(irun "$work/empty")"; then fail "empty answers succeeded: $out"; fi
expect "no answer (end of input)" a11

echo "== no terminal and no token: error with the non-interactive form, before downloading"
if out="$(LOCALDNS_BASE_URL="file://$work/nowhere" LOCALDNS_AGENT_CONF="$none_conf" sh -s <"$repo/install.sh" 2>&1)"; then
	fail "no tty, no token succeeded"
fi
echo "$out"
expect "a join token is needed and there is no terminal to ask for it" a12
expect "curl -fsSL https://get.tiepduong.dev/localdns | sh -s -- --join-token 'ldj1-…'" a12
expect "Join by approval needs a terminal." a12
reject "fetching" a12

echo "== upgrade prompt on an installed machine"
out="$(LOCALDNS_TTY="$(answers u1 'n')" LOCALDNS_BASE_URL="file://$root" sh -s -- --dry-run <"$repo/install.sh" 2>&1)" || fail "u1: $out"
expect "Upgrade localdns to v9.9.9 (keeps settings)? [Y/n]" u1
expect "nothing changed" u1
reject "would run" u1
out="$(LOCALDNS_TTY="$(answers u2 '')" LOCALDNS_BASE_URL="file://$root" sh -s -- --dry-run <"$repo/install.sh" 2>&1)" || fail "u2: $out"
expect "upgrading the agent to v9.9.9" u2
expect "would run as root: localdns install" u2
out="$(LOCALDNS_BASE_URL="file://$root" sh -s -- --dry-run <"$repo/install.sh" 2>&1)" || fail "u3: $out"
reject "Upgrade localdns" u3
expect "upgrading the agent to v9.9.9" u3
echo "ok"

echo "== checksum mismatch"
bad="$work/bad"
cp -R "$root" "$bad"
printf 'tampered' >>"$bad/latest/download/localdns_9.9.9_${os}_${arch}.tar.gz"
if out="$(LOCALDNS_BASE_URL="file://$bad" sh -s -- --dry-run <"$repo/install.sh" 2>&1)"; then
	fail "checksum mismatch succeeded: $out"
fi
echo "$out"
grep -q "checksum mismatch for localdns_9.9.9_${os}_${arch}.tar.gz" <<<"$out" || fail "mismatch message"
grep -q "nothing was installed" <<<"$out" || fail "mismatch message"

echo "== temp dir removed"
tmpbase="$work/tmp"
mkdir -p "$tmpbase"
TMPDIR="$tmpbase" LOCALDNS_BASE_URL="file://$root" sh -s -- --dry-run <"$repo/install.sh" >/dev/null 2>&1 || fail "run with TMPDIR"
TMPDIR="$tmpbase" LOCALDNS_BASE_URL="file://$bad" sh -s -- --dry-run <"$repo/install.sh" >/dev/null 2>&1 || true
[ -z "$(ls -A "$tmpbase")" ] || fail "temp files left behind: $(ls -A "$tmpbase")"
echo "ok"

if [ "${LOCALDNS_TEST_HTTP:-0}" = 1 ]; then
	port=18765
	python3 -m http.server --bind 127.0.0.1 --directory "$root" "$port" >/dev/null 2>&1 &
	server_pid=$!
	for _ in $(seq 50); do
		curl -fs "http://127.0.0.1:$port/latest/download/SHA256SUMS" >/dev/null 2>&1 && break
		sleep 0.1
	done
	for dl in curl wget; do
		command -v "$dl" >/dev/null || fail "$dl is needed for LOCALDNS_TEST_HTTP=1"
		echo "== http with $dl"
		out="$(LOCALDNS_BASE_URL="http://127.0.0.1:$port" LOCALDNS_DOWNLOADER="$dl" sh -s -- --dry-run --join-token x <"$repo/install.sh" 2>&1)" ||
			fail "$dl: $out"
		echo "$out"
		grep -q "downloaded localdns v9.9.9" <<<"$out" || fail "$dl: wrong binary"
		if out="$(LOCALDNS_BASE_URL="http://127.0.0.1:$port" LOCALDNS_DOWNLOADER="$dl" sh -s -- --dry-run --version v1.0.0 <"$repo/install.sh" 2>&1)"; then
			fail "$dl: 404 succeeded"
		fi
		grep -q "download failed" <<<"$out" || fail "$dl: 404 message: $out"
	done
fi

echo "PASS: install.sh"
