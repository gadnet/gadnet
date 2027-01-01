#!/bin/sh
exec sh "$(dirname -- "$0")/../../image/tools/build-openssl-security-package.sh" "$@"
