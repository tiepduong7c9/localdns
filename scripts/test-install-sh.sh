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
cleanup() {
	if [ -n "$server_pid" ]; then kill "$server_pid" 2>/dev/null || true; fi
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

echo "== no-argument upgrade without an installed agent stops before downloading"
if out="$(LOCALDNS_BASE_URL="file://$work/nowhere" LOCALDNS_AGENT_CONF="$work/none/agent.conf" sh -s <"$repo/install.sh" 2>&1)"; then
	fail "no-arg run without agent.conf succeeded"
fi
echo "$out"
grep -q "no agent is installed here" <<<"$out" || fail "no-arg message: $out"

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
