#!/bin/bash

LIB_ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

source "${LIB_ROOT_DIR}/core/logging.sh"
source "${LIB_ROOT_DIR}/services/service-management.sh"
source "${LIB_ROOT_DIR}/core/validation.sh"
source "${LIB_ROOT_DIR}/core/stage-tracking.sh"

if [ "${DEBUG_FIRST_BOOT:-0}" = "1" ]; then
    log "DEBUG" "Stage 1 modules loaded successfully:"
    log "DEBUG" "  - core/logging.sh                     (13 logging functions)"
    log "DEBUG" "  - services/service-management.sh      (5 service functions)"
    log "DEBUG" "  - core/validation.sh                  (8 validation functions)"
    log "DEBUG" "  - core/stage-tracking.sh              (14 stage/utility functions)"
    log "DEBUG" "Total: 40 functions available (13 + 5 + 8 + 14)"
fi
