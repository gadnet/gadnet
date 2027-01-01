#!/bin/bash

cd "$(dirname "$0")/../../scripts/deployment" || exit 1

sudo bash ./deploy.sh flash
rc=$?

echo
read -rp "Flash finished (exit ${rc}). Press Enter to close this window... " _ || true
exit "$rc"
