#!/bin/bash

GADNET_WORKTREE_INPUTS=(
    config/firmware-hashes.conf
    config/fleet
    .sbom-npm
    scripts/deployment/.cache/openssl-security
    scripts/deployment/.cache/security-backports
    scripts/deployment/.cache/llama-runtime
    scripts/deployment/.cache/piper-runtime
    scripts/deployment/.cache/whisper-runtime
)

GADNET_WORKTREE_ARTIFACTS=(
    'artifacts/sbom-*.json'
    'artifacts/cve-*.json'
    'artifacts/sbom-history'
)

main_checkout_root() {
    local common
    common=$(git -C "$PROJECT_ROOT" rev-parse --path-format=absolute --git-common-dir 2>/dev/null) || return 0
    local main
    main=$(cd "$(dirname "$common")" 2>/dev/null && pwd) || return 0
    if [[ "$main" != "$(cd "$PROJECT_ROOT" && pwd)" ]]; then
        printf '%s\n' "$main"
    fi
}

seed_worktree_inputs() {
    local main
    main=$(main_checkout_root)
    [[ -n "$main" ]] || return 0
    export GADNET_MAIN_CHECKOUT="$main"
    info "Building from a worktree; gitignored inputs come from $main"
    local rel
    for rel in "${GADNET_WORKTREE_INPUTS[@]}"; do
        [[ -e "$PROJECT_ROOT/$rel" ]] && continue
        if [[ ! -e "$main/$rel" ]]; then
            continue
        fi
        mkdir -p "$(dirname "$PROJECT_ROOT/$rel")"
        cp -a "$main/$rel" "$PROJECT_ROOT/$rel"
        info "  seeded $rel"
    done
    while IFS= read -r rel; do
        [[ -n "$rel" && ! -e "$PROJECT_ROOT/$rel" && -e "$main/$rel" ]] || continue
        mkdir -p "$(dirname "$PROJECT_ROOT/$rel")"
        cp -a "$main/$rel" "$PROJECT_ROOT/$rel"
        info "  seeded $rel"
    done < <(python3 "$PROJECT_ROOT/image/build-lib/voice-assets.py" --list-inputs "$PROJECT_ROOT")
    local pattern src
    for pattern in "${GADNET_WORKTREE_ARTIFACTS[@]}"; do
        for src in $main/$pattern; do
            [[ -e "$src" ]] || continue
            rel="${src#"$main"/}"
            [[ -e "$PROJECT_ROOT/$rel" ]] && continue
            mkdir -p "$(dirname "$PROJECT_ROOT/$rel")"
            cp -a "$src" "$PROJECT_ROOT/$rel"
            info "  seeded $rel"
        done
    done
}

verify_build_inputs() {
    local missing=()
    # shellcheck source=../config/openssl-security.conf
    source "$PROJECT_ROOT/image/config/openssl-security.conf" || return 1
    local openssl_dir="$CACHE_DIR/openssl-security/$OPENSSL_SECURITY_VERSION/aarch64"
    [[ -f "$openssl_dir/SHA256SUMS" ]] || missing+=(
        "$openssl_dir (build it: bash image/tools/build-openssl-security-package.sh)"
    )
    local rel
    while IFS= read -r rel; do
        [[ -z "$rel" || -f "$PROJECT_ROOT/$rel" ]] || missing+=("$rel (pinned voice model)")
    done < <(python3 "$PROJECT_ROOT/image/build-lib/voice-assets.py" --list-inputs "$PROJECT_ROOT")
    if [[ "${GADNET_RELEASE_BUILD:-0}" == "1" ]]; then
        compgen -G "$PROJECT_ROOT/config/fleet/*.key" >/dev/null || missing+=(
            "config/fleet/<fleet-id>.key (the fleet signing key; never in git)"
        )
    fi
    if ! command -v go >/dev/null 2>&1; then
        missing+=("go (Go 1.27+, validates the finished image with the Card Updater)")
    elif declare -F ensure_go_env >/dev/null; then
        ensure_go_env
        (cd "$PROJECT_ROOT/tools/card-updater" && go env GOMODCACHE >/dev/null 2>&1) \
            || missing+=("a working Go environment for tools/card-updater (GOMODCACHE=$GOMODCACHE)")
    fi
    if (( ${#missing[@]} )); then
        error "❌ Build inputs missing (gitignored, not in this checkout or the main one):"
        local item
        for item in "${missing[@]}"; do
            error "   - $item"
        done
        return 1
    fi
}
