#!/usr/bin/env bash
# Install an operator-generated and independently verified local Fleet package.
set -euo pipefail
[[ $# = 1 && -f "$1" ]] || { echo "Usage: $0 trusted-local-fleet-package"; exit 1; }
package="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
[[ $(id -u) != 0 ]] || { echo "Run without sudo; the OS installer prompts when needed"; exit 1; }
case "$(uname -s):$package" in
  Linux:*.deb) command -v dpkg >/dev/null; installer=(sudo dpkg -i "$package");;
  Linux:*.rpm) command -v rpm >/dev/null; installer=(sudo rpm -i "$package");;
  Darwin:*.pkg) installer=(sudo installer -pkg "$package" -target /);;
  *) echo "Unsupported local package/platform"; exit 1;;
esac
printf 'Install the Fleet agent as root from %s? Verify its provenance first. [y/N] ' "$package"
read -r answer
[[ "$answer" = y || "$answer" = Y ]] || exit 1
"${installer[@]}"
echo "Confirm this host checks in via the Fleet UI."
