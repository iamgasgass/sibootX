#!/bin/sh
# Installs siboot into iSH (App Store) and runs it. In iSH:
#
#   wget -qO- https://raw.githubusercontent.com/iamgasgass/siboot/main/ish/install.sh | sh
#
# Where raw.githubusercontent.com is blocked (mainland China, Iran), the same
# script through jsDelivr:
#
#   wget -qO- https://fastly.jsdelivr.net/gh/iamgasgass/siboot@main/ish/install.sh | sh
#
# Puts siboot in ~/.siboot/bin/siboot-i586 and the `siboot` command in
# /usr/local/bin, and runs it. Run it again, or `siboot update`, to update.
set -eu

# Where ish/bin/siboot-i586 comes from (REPO, BRANCH: siboot update reads
# them too), tried in order: GitHub, then the same file through jsDelivr's
# CDNs. Whichever answers, the copy has to match SHA256, so a mirror can't
# change what runs. SIBOOT_BASE replaces the list (one URL, or several).
REPO=iamgasgass/siboot
BRANCH=main
SOURCES="https://raw.githubusercontent.com/$REPO/$BRANCH/ish
https://fastly.jsdelivr.net/gh/$REPO@$BRANCH/ish
https://gcore.jsdelivr.net/gh/$REPO@$BRANCH/ish
https://cdn.jsdelivr.net/gh/$REPO@$BRANCH/ish"
SOURCES="${SIBOOT_BASE:-$SOURCES}"
# Of bin/siboot-i586, updated with it: a download that doesn't match (an
# error page, a cut-off transfer, a stale mirror) is never run.
SHA256=464c35d6918431af3da2ab6e72b1515aecb965bdf49a2420969b82e2e06bdca3
SIZE=6392668

DIR="$HOME/.siboot/bin"
BIN="$DIR/siboot-i586"

ok() { printf '  \033[1;32m✓\033[0m %s\n' "$1"; }
warn() { printf '  \033[1;33m▲\033[0m %s\n' "$1"; }
fail() {
  printf '  \033[1;31m✗\033[0m %s\n' "$1" >&2
  exit 1
}

# iSH runs 32-bit x86 Linux (Alpine): uname says i686.
case "$(uname -m)" in
  i386 | i486 | i586 | i686 | x86) ;;
  *) fail "This is siboot for iSH (32-bit x86); this is $(uname -m). In rootshell use rootshell/install.sh." ;;
esac

# A connection to a blocked host can hang instead of failing: give up on
# one that sends nothing for 30 seconds. iSH has busybox wget; curl when
# it's been added (apk add curl).
fetch() {
  if command -v curl > /dev/null 2>&1; then
    curl -fsSL --connect-timeout 20 -y 30 -Y 1 "$1" -o "$2"
  else
    wget -q -T 30 -O "$2" "$1"
  fi
}

host() { printf '%s\n' "$1" | cut -d / -f 3; }
sha() { sha256sum "$1" | cut -d ' ' -f 1; }
megabytes() {
  tenths=$(($1 * 10 / 1048576))
  printf '%d.%d' $((tenths / 10)) $((tenths % 10))
}

mkdir -p "$DIR"
if [ -f "$BIN" ] && [ "$(sha "$BIN")" = "$SHA256" ]; then
  ok "siboot is up to date"
else
  got=
  why=
  mismatched=
  for base in $SOURCES; do
    [ -n "$why" ] && warn "$why Trying $(host "$base")."
    echo "  Downloading siboot ($(megabytes "$SIZE") MB) from $(host "$base")…"
    rm -f "$BIN.part"
    if fetch "$base/bin/siboot-i586" "$BIN.part"; then
      if [ "$(sha "$BIN.part")" = "$SHA256" ]; then
        got=$base
        break
      fi
      mismatched=1
      why="The copy from $(host "$base") didn't match its checksum."
    else
      why="Couldn't download siboot from $(host "$base")."
    fi
  done
  if [ -z "$got" ]; then
    rm -f "$BIN.part"
    [ -n "$mismatched" ] && fail "The siboot download didn't match its checksum: a new siboot may have just come out. Try again in a few minutes."
    fail "Couldn't download siboot from GitHub or its mirrors. Check the internet connection. Where GitHub is blocked, turn on a VPN that reaches it and run this again: siboot asks for LocalDevVPN once it has what it needs."
  fi
  chmod 755 "$BIN.part"
  mv -f "$BIN.part" "$BIN"
  ok "siboot downloaded from $(host "$got") and checked"
fi

# The `siboot` command (/usr/local/bin/siboot): iSH's shell runs as root.
"$BIN" install

# Piped into sh, stdin is this script, and siboot reads Return from the
# terminal the first time.
if [ -t 0 ]; then
  exec /usr/local/bin/siboot "$@"
elif [ -r /dev/tty ] && (: < /dev/tty) 2> /dev/null; then
  exec /usr/local/bin/siboot "$@" < /dev/tty
else
  exec /usr/local/bin/siboot "$@"
fi
