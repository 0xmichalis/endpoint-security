#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ ! -e .env && ! -L .env ]] || { echo "Refusing to overwrite .env" >&2; exit 1; }

# Let each generator fail before publishing even part of the credential set.
mysql_root=$(openssl rand -hex 32)
mysql_user=$(openssl rand -hex 32)
fleet_key=$(openssl rand -base64 32)
ingest=$(openssl rand -hex 32)

tmp=$(mktemp .env.tmp.XXXXXXXX)
trap 'rm -f "$tmp"' EXIT
{
  printf 'MYSQL_ROOT_PASSWORD=%s\n' "${mysql_root:?}"
  printf 'MYSQL_PASSWORD=%s\n' "${mysql_user:?}"
  printf 'FLEET_SERVER_PRIVATE_KEY=%s\n' "${fleet_key:?}"
  printf 'INGEST_TOKEN=%s\n' "${ingest:?}"
} > "$tmp"
# A concurrent initializer must never replace a file another process created.
ln "$tmp" .env
