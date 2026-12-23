#!/usr/bin/env bash
set -euo pipefail
umask 077
set -o noclobber
{
  printf 'MYSQL_ROOT_PASSWORD=%s\n' "$(openssl rand -hex 32)"
  printf 'MYSQL_PASSWORD=%s\n' "$(openssl rand -hex 32)"
  printf 'FLEET_SERVER_PRIVATE_KEY=%s\n' "$(openssl rand -base64 32)"
  printf 'INGEST_TOKEN=%s\n' "$(openssl rand -hex 32)"
} > .env
