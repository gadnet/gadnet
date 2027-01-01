#!/bin/sh
exec sh "$(dirname -- "$0")/../../release/server/build-update-server-image.sh" "$@"
