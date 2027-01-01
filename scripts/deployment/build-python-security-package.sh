#!/bin/sh
exec sh "$(dirname -- "$0")/../../image/tools/build-python-security-package.sh" "$@"
