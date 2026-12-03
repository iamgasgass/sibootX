# siboot X for rootshell (App Store). In a rootshell tab:
#   sh -c "$(curl -fsSL https://raw.githubusercontent.com/iamgasgass/sibootX/main/rootshell/install.sh)"
# BRANCH below is where it downloads from.
# Puts siboot X in ~/bin/sibootx.wasm, the sibootx command in ~/.rootshellrc, and
# runs it. Run it again to update.
#
# rootshell's sh runs a script given with -c, not one piped to it, and its
# interpreter runs no pipeline of programs: so this script has no pipes, no
# loops and no &&. sibootx.wasm checks the download against SHA256 (rootshell
# has no sha256sum); where raw.githubusercontent.com is blocked, the same
# file comes from jsDelivr.
SHA256=0ca40f3adc68d1fae7cad76ddbeb23607b1dc605a81b80f043382a45db6aee14
FILE=rootshell/bin/sibootx.wasm
BRANCH=main
cd ~ || exit 1
# rootshell holds this tab's curl and mkdir while siboot X runs in another tab:
# then only its page opens.
if [ -f .sibootx/live ]; then
  if [ -f bin/sibootx.wasm ]; then
    if bin/sibootx.wasm --join install; then exit 0; fi
  fi
fi
[ -d bin ] || mkdir bin
[ -d .sibootx ] || mkdir .sibootx
echo "Downloading siboot X..."
got=""
if curl -fsL --connect-timeout 20 -o bin/sibootx-new.wasm "https://raw.githubusercontent.com/iamgasgass/sibootX/$BRANCH/$FILE"; then
  if bin/sibootx-new.wasm verify bin/sibootx-new.wasm "$SHA256"; then got=yes; fi
fi
if [ -z "$got" ]; then
  echo "Trying jsDelivr..."
  if curl -fsL --connect-timeout 20 -o bin/sibootx-new.wasm "https://cdn.jsdelivr.net/gh/iamgasgass/sibootX@$BRANCH/$FILE"; then
    if bin/sibootx-new.wasm verify bin/sibootx-new.wasm "$SHA256"; then got=yes; fi
  fi
fi
if [ -z "$got" ]; then
  if curl -fsL --connect-timeout 20 -o bin/sibootx-new.wasm "https://fastly.jsdelivr.net/gh/iamgasgass/sibootX@$BRANCH/$FILE"; then
    if bin/sibootx-new.wasm verify bin/sibootx-new.wasm "$SHA256"; then got=yes; fi
  fi
fi
if [ -z "$got" ]; then
  if curl -fsL --connect-timeout 20 -o bin/sibootx-new.wasm "https://gcore.jsdelivr.net/gh/iamgasgass/sibootX@$BRANCH/$FILE"; then
    if bin/sibootx-new.wasm verify bin/sibootx-new.wasm "$SHA256"; then got=yes; fi
  fi
fi
if [ -z "$got" ]; then
  rm -f bin/sibootx-new.wasm
  echo "Couldn't download siboot X. Check the internet"
  echo "connection, wait a few minutes after an"
  echo "update, and try again."
  exit 1
fi
mv -f bin/sibootx-new.wasm bin/sibootx.wasm || exit 1
bin/sibootx.wasm install || exit 1
. ./.rootshellrc
siboot X
