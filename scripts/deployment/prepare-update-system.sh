#!/bin/sh
exec sh "$(dirname -- "$0")/../../release/server/prepare-update-system.sh" "$@"
