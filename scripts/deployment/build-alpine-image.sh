#!/bin/bash
exec bash "$(dirname "${BASH_SOURCE[0]}")/../../image/build-alpine-image.sh" "$@"
