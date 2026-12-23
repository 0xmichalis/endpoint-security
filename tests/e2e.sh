#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# Isolated test checkout with no pre-existing .env.
test ! -e .env
export COMPOSE_PROJECT_NAME="endpoint-poc-test-$$"
trap 'docker compose down -v --remove-orphans; rm -f .env' EXIT
./config/init-env.sh
set -a
source .env
set +a
export BUMBLEBEE="$(command -v bumblebee)"
docker compose up --build --wait --wait-timeout 300
python3 tests/e2e.py
