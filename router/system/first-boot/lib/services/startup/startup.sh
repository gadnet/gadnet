#!/bin/bash

set -euo pipefail

STARTUP_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

LIB_ROOT="$(cd "$STARTUP_LIB_DIR/../.." && pwd)"

source "${STARTUP_LIB_DIR}/utils.sh"
source "${STARTUP_LIB_DIR}/bridges.sh"
source "${STARTUP_LIB_DIR}/core.sh"
source "${STARTUP_LIB_DIR}/additional.sh"

source "${LIB_ROOT}/stages/stage2-finalize.sh"

if [ "${DEBUG_FIRST_BOOT:-0}" = "1" ]; then
    log "DEBUG" "Service startup modules loaded successfully:"
    log "DEBUG" "  - service-startup-utils.sh       (utilities)"
    log "DEBUG" "  - service-startup-bridges.sh     (bridges)"
    log "DEBUG" "  - service-startup-core.sh        (core services)"
    log "DEBUG" "  - service-startup-additional.sh  (additional services)"
    log "DEBUG" "  - service-startup-finalize.sh    (finalization)"
fi

