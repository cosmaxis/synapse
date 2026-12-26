#!/usr/bin/env bash
# Verify install.sh end to end without needing a published GitHub release.
#
# Builds a fake release layout (two ARM64 tarballs, each holding a stub
# `synapse`, plus a real checksums.txt), serves it over localhost HTTP, and
# points install.sh at it through SYNAPSE_BASE_URL.
#
# The load-bearing case is the corrupted checksum: it must abort with a
# non-zero exit and leave nothing installed. A verifier that only ever sees
# good input has not been tested.
#
# Usage: ci/install-check.sh
#
# shellcheck disable=SC2317,SC2329  # helpers run indirectly, via `check` and `trap`
set -euo pipefail

INSTALLER="${INSTALLER:-./install.sh}"
[ -f "$INSTALLER" ] || { echo "::error::not found: $INSTALLER (run from repo root)" >&2; exit 1; }
INSTALLER="$(cd "$(dirname "$INSTALLER")" && pwd)/$(basename "$INSTALLER")"

command -v python3 >/dev/null || { echo "::error::python3 required" >&2; exit 1; }

FAKE_VERSION='v9.9.9'

WORK="$(mktemp -d)"
SRV_PID=''
cleanup() {
  if [ -n "$SRV_PID" ]; then
    kill "$SRV_PID" 2>/dev/null || true
    wait "$SRV_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

fail=0
note() { printf '%s\n' "$*" >&2; }

# check <description> <command...> — runs the command itself so a failing
# assertion never trips `set -e` and the run reports every failure, not just
# the first.
check() {
  local desc="$1"; shift
  if "$@"; then
    echo "  ok    $desc"
  else
    note "::error::$desc"
    fail=1
  fi
}

# Inverse of check: the command is required to fail.
check_fails() {
  local desc="$1"; shift
  if "$@"; then
    note "::error::$desc (command unexpectedly succeeded)"
    fail=1
  else
    echo "  ok    $desc"
  fi
}

sha256_of() {
  if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

no_staging_files() { # destination dir must hold no .synapse.* leftovers
  ! compgen -G "$1/.synapse.*" >/dev/null
}

# --- expected target for this machine --------------------------------------
# Derived here independently of install.sh, so the two can disagree.
case "$(uname -m)" in
  arm64 | aarch64) arch='aarch64' ;;
  x86_64 | amd64)  note "::error::x86_64 is no longer supported"; exit 1 ;;
  *) note "::error::unsupported arch for this test: $(uname -m)"; exit 1 ;;
esac
case "$(uname -s)" in
  Darwin) EXPECT_TARGET="${arch}-apple-darwin" ;;
  Linux)  EXPECT_TARGET="${arch}-unknown-linux-gnu" ;;
  *) note "::error::unsupported os for this test: $(uname -s)"; exit 1 ;;
esac
EXPECT_STUB="synapse 9.9.9 (stub $EXPECT_TARGET)"
echo "== fake release for $EXPECT_TARGET"

# --- build the fake release ------------------------------------------------
# Both shipped targets get an asset. Each stub names its own target, so a
# wrong pick is visible in the installed binary's output rather than passing
# silently.
RELEASE="$WORK/release"
STAGE="$WORK/stage"
mkdir -p "$RELEASE" "$STAGE"

for t in aarch64-apple-darwin aarch64-unknown-linux-gnu; do
  cat > "$STAGE/synapse" <<EOF
#!/bin/sh
[ "\${1:-}" = version ] && { echo 'synapse 9.9.9 (stub $t)'; exit 0; }
echo "stub: unexpected args: \$*" >&2
exit 2
EOF
  chmod +x "$STAGE/synapse"
  tar -czf "$RELEASE/synapse-9.9.9-$t.tar.gz" -C "$STAGE" synapse
done

( cd "$RELEASE" && for f in ./*.tar.gz; do
    printf '%s  %s\n' "$(sha256_of "$f")" "${f#./}"
  done > checksums.txt )
cp "$RELEASE/checksums.txt" "$WORK/checksums.good"

GOOD_SUM="$(grep -- "-${EXPECT_TARGET}.tar.gz" "$WORK/checksums.good" | cut -d' ' -f1)"

# --- serve it on a free port ----------------------------------------------
PORT="$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')"
python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$RELEASE" >"$WORK/srv.log" 2>&1 &
SRV_PID=$!

for _ in $(seq 50); do
  curl -fsS "http://127.0.0.1:$PORT/checksums.txt" -o /dev/null 2>/dev/null && break
  sleep 0.1
done
check "fake release served on 127.0.0.1:$PORT" \
  curl -fsS "http://127.0.0.1:$PORT/checksums.txt" -o /dev/null

BASE="http://127.0.0.1:$PORT"

run_installer() { # run_installer <install-dir> <log>
  env SYNAPSE_BASE_URL="$BASE" \
      SYNAPSE_VERSION="$FAKE_VERSION" \
      SYNAPSE_INSTALL_DIR="$1" \
      HOME="$WORK/home" \
      sh "$INSTALLER" >"$2" 2>&1
}

run_installer_at() { # run_installer_at <base-url> <install-dir> <log>
  env SYNAPSE_BASE_URL="$1" \
      SYNAPSE_VERSION="$FAKE_VERSION" \
      SYNAPSE_INSTALL_DIR="$2" \
      HOME="$WORK/home" \
      sh "$INSTALLER" >"$3" 2>&1
}

run_installer_with_tmpdir() { # run_installer_with_tmpdir <tmpdir> <install-dir> <log>
  env TMPDIR="$1" \
      SYNAPSE_BASE_URL="$BASE" \
      SYNAPSE_VERSION="$FAKE_VERSION" \
      SYNAPSE_INSTALL_DIR="$2" \
      HOME="$WORK/home" \
      sh "$INSTALLER" >"$3" 2>&1
}

# ==========================================================================
echo "== happy path"
# ==========================================================================
BIN1="$WORK/bin1"
check "installer exited 0" run_installer "$BIN1" "$WORK/run1.log"

check "selected target $EXPECT_TARGET" \
  grep -q -- "$EXPECT_TARGET" "$WORK/run1.log"
check "downloaded the matching asset" \
  grep -q -- "synapse-9.9.9-${EXPECT_TARGET}.tar.gz" "$WORK/run1.log"
check "reported the verified sha256 $GOOD_SUM" \
  grep -q -- "$GOOD_SUM" "$WORK/run1.log"

check "binary landed at the destination" test -f "$BIN1/synapse"
check "binary is executable"            test -x "$BIN1/synapse"

# Proves the *right* tarball was extracted, not merely some tarball.
installed_version() { [ "$("$BIN1/synapse" version)" = "$EXPECT_STUB" ]; }
check "extracted binary is the $EXPECT_TARGET build" installed_version

check "post-install smoke check ran 'synapse version'" \
  grep -qF -- "$EXPECT_STUB" "$WORK/run1.log"
check "printed 'synapse install' next step" \
  grep -q -- "synapse install" "$WORK/run1.log"
check "printed 'auto-update enable' next step" \
  grep -q -- "auto-update enable" "$WORK/run1.log"
check "no staging temp file left behind" no_staging_files "$BIN1"

# ==========================================================================
echo "== corrupted checksum must be rejected"
# ==========================================================================
# Flip only the recorded hash for this machine's asset. The tarball itself is
# untouched and perfectly valid, so the sole reason to refuse is verification.
python3 - "$RELEASE/checksums.txt" "$EXPECT_TARGET" <<'PY'
import sys
path, target = sys.argv[1], sys.argv[2]
lines = []
for line in open(path):
    h, _, name = line.partition('  ')
    if name.strip().endswith(f'-{target}.tar.gz'):
        h = 'dead' + h[4:]          # same length, wrong value
    lines.append(f'{h}  {name.lstrip()}')
open(path, 'w').write(''.join(lines))
PY
check "checksums.txt corrupted for $EXPECT_TARGET" \
  grep -q "^dead" "$RELEASE/checksums.txt"

BIN2="$WORK/bin2"
check_fails "installer exited non-zero on bad checksum" \
  run_installer "$BIN2" "$WORK/run2.log"
check "nothing installed after rejection"        test ! -e "$BIN2/synapse"
check "no partial staging file after rejection"  no_staging_files "$BIN2"
check "explained the mismatch to the user" \
  grep -qi "mismatch" "$WORK/run2.log"
check "did not extract before verifying" \
  grep -qi "refusing to install" "$WORK/run2.log"

# A failed reinstall over a good binary must not damage it.
check_fails "failed reinstall over an existing install exits non-zero" \
  run_installer "$BIN1" "$WORK/run3.log"
check "failed reinstall left the existing binary intact" installed_version

cp "$WORK/checksums.good" "$RELEASE/checksums.txt"

# ==========================================================================
echo "== asset traversal must be rejected"
# ==========================================================================
# The manifest controls ASSET. The installer must reject traversal before it
# can use that value in either a URL or a local temporary-file path.
ESCAPED_ASSET="../escaped-${EXPECT_TARGET}.tar.gz"
cp "$RELEASE/synapse-9.9.9-${EXPECT_TARGET}.tar.gz" \
   "$RELEASE/escaped-${EXPECT_TARGET}.tar.gz"
python3 - "$RELEASE/checksums.txt" "$EXPECT_TARGET" <<'PY'
import sys
path, target = sys.argv[1], sys.argv[2]
lines = []
for line in open(path):
    digest, separator, name = line.partition('  ')
    if name.strip() == f'synapse-9.9.9-{target}.tar.gz':
        lines.append(f'{digest}  ../escaped-{target}.tar.gz\n')
    else:
        lines.append(line)
open(path, 'w').write(''.join(lines))
PY
check "checksums.txt contains a traversal asset" \
  grep -qF -- "$ESCAPED_ASSET" "$RELEASE/checksums.txt"

INSTALLER_TMP="$WORK/installer-tmp"
mkdir "$INSTALLER_TMP"
BIN_TRAVERSAL="$WORK/bin-traversal"
check_fails "traversal asset name exits non-zero" \
  run_installer_with_tmpdir "$INSTALLER_TMP" "$BIN_TRAVERSAL" "$WORK/traversal.log"
check "traversal asset name is rejected before download" \
  grep -q "path traversal" "$WORK/traversal.log"
check "nothing installed after traversal rejection" \
  test ! -e "$BIN_TRAVERSAL/synapse"
check "traversal asset did not escape installer temp directory" \
  test ! -e "$INSTALLER_TMP/escaped-${EXPECT_TARGET}.tar.gz"
cp "$WORK/checksums.good" "$RELEASE/checksums.txt"

# ==========================================================================
echo "== release without a build for this target is refused"
# ==========================================================================
grep -v -- "-${EXPECT_TARGET}.tar.gz" "$WORK/checksums.good" > "$RELEASE/checksums.txt"
BIN4="$WORK/bin4"
check_fails "missing target build exits non-zero" \
  run_installer "$BIN4" "$WORK/run4.log"
check "nothing installed when target is absent" test ! -e "$BIN4/synapse"
cp "$WORK/checksums.good" "$RELEASE/checksums.txt"

# ==========================================================================
echo "== unreachable asset host is refused"
# ==========================================================================
BIN5="$WORK/bin5"
check_fails "unreachable base URL exits non-zero" \
  run_installer_at "http://127.0.0.1:1" "$BIN5" "$WORK/run5.log"
check "nothing installed when host is unreachable" test ! -e "$BIN5/synapse"

# ==========================================================================
echo "== non-https base URL is refused"
# ==========================================================================
BIN6="$WORK/bin6"
check_fails "plain http on a non-local host exits non-zero" \
  run_installer_at "http://example.com/synapse" "$BIN6" "$WORK/run6.log"
check "nothing installed for an untrusted URL" test ! -e "$BIN6/synapse"

# ==========================================================================
echo "== malformed localhost port is refused"
# ==========================================================================
BIN7="$WORK/bin7"
check_fails "malformed localhost port http://127.0.0.1:80evil.com exits non-zero" \
  run_installer_at "http://127.0.0.1:80evil.com" "$BIN7" "$WORK/run7.log"
check "malformed localhost port explains rejection" \
  grep -qi "invalid port" "$WORK/run7.log"
check "nothing installed for malformed localhost port" test ! -e "$BIN7/synapse"

# ==========================================================================
echo "== URL with userinfo (@) is refused"
# ==========================================================================
BIN8="$WORK/bin8"
check_fails "userinfo URL https://user@example.com exits non-zero" \
  run_installer_at "https://user@example.com" "$BIN8" "$WORK/run8.log"
check "userinfo URL explains rejection" \
  grep -qi "userinfo" "$WORK/run8.log"
check "nothing installed for userinfo URL" test ! -e "$BIN8/synapse"

# ==========================================================================
echo "== non-64-hex checksum is refused"
# ==========================================================================
python3 - "$RELEASE/checksums.txt" "$EXPECT_TARGET" <<'PY'
import sys
path, target = sys.argv[1], sys.argv[2]
lines = []
for line in open(path):
    _, _, name = line.partition('  ')
    if name.strip().endswith(f'-{target}.tar.gz'):
        lines.append(f'not-a-valid-sha256  {name.lstrip()}')
    else:
        lines.append(line)
open(path, 'w').write(''.join(lines))
PY
BIN9="$WORK/bin9"
check_fails "non-64-hex checksum exits non-zero" \
  run_installer "$BIN9" "$WORK/run9.log"
check "non-64-hex checksum explains invalid digest" \
  grep -qi "64-character hex" "$WORK/run9.log"
check "nothing installed for invalid checksum format" test ! -e "$BIN9/synapse"
cp "$WORK/checksums.good" "$RELEASE/checksums.txt"

# ==========================================================================
if [ "$fail" -ne 0 ]; then
  note ''
  note "install-check FAILED"
  exit 1
fi

echo ''
echo "install-check passed"
exit 0
