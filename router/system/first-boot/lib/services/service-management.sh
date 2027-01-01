#!/bin/bash

is_service_running() {
    local service="$1"
    rc-service "$service" status >/dev/null 2>&1
}

start_service() {
    local service="$1"

    if ! is_service_running "$service"; then
        log "INFO" "Starting service: $service"
        rc-service "$service" start
    else
        log "DEBUG" "Service already running: $service"
    fi
}

