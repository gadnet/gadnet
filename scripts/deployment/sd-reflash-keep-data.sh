#!/bin/bash
exec bash "$(dirname "${BASH_SOURCE[0]}")/../../tools/router-recovery/sd-reflash-keep-data.sh" "$@"
