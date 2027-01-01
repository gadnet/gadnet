#!/bin/bash

SBOM_OUTPUT_DIR="${PROJECT_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}/artifacts"
SBOM_SCHEMA_VERSION="1.6"
SBOM_SUPPLIER_NAME="gadnet.pl"
SBOM_SUPPLIER_URL="https://gadnet.pl"

_sbom_project_version() {
    local root="${PROJECT_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"

    if [[ -n "${GADNET_VERSION:-}" ]]; then
        printf '%s' "${GADNET_VERSION}"
        return
    fi

    local conf="${root}/config/system.conf"
    if [[ -f "$conf" ]]; then
        local v
        v=$(awk -F'"' '/^[[:space:]]*export[[:space:]]+GADNET_VERSION[[:space:]]*=/ {print $2; exit}' "$conf")
        if [[ -n "$v" ]]; then
            printf '%s' "$v"
            return
        fi
    fi

    local pyproject="${root}/config/pyproject.toml"
    if [[ -f "$pyproject" ]]; then
        awk -F'"' '/^version[[:space:]]*=/ {print $2; exit}' "$pyproject"
    else
        echo "unknown"
    fi
}

_sbom_source_date_epoch() {
    local epoch
    epoch=$(git -C "${PROJECT_ROOT:-.}" log -1 --format=%ct HEAD 2>/dev/null || true)
    if [[ -n "$epoch" ]]; then
        printf '%s' "$epoch"
    else
        date +%s
    fi
}

_sbom_source_hash() {
    local hasher_input
    hasher_input=$(mktemp)
    trap 'rm -f "$hasher_input"' RETURN
    local path
    for path in "$@"; do
        if [[ -f "$path" ]]; then
            printf '%s\0' "$(basename "$path")" >> "$hasher_input"
            cat "$path" >> "$hasher_input"
            printf '\n' >> "$hasher_input"
        else
            printf 'MISSING:%s' "$path" >> "$hasher_input"
        fi
    done
    sha256sum "$hasher_input" | awk '{print $1}'
    rm -f "$hasher_input"
}

_sbom_finalize() {
    local sbom_file="$1"
    local surface="$2"
    shift 2
    local source_hash=""
    if [[ $# -gt 0 ]]; then
        source_hash=$(_sbom_source_hash "$@")
    fi

    if [[ ! -s "$sbom_file" ]]; then
        warn "  SBOM $surface is empty: $sbom_file"
        return 1
    fi

    if ! python3 -m json.tool "$sbom_file" >/dev/null 2>&1; then
        warn "  SBOM $surface is not valid JSON: $sbom_file"
        return 1
    fi

    local tmp="${sbom_file}.tmp"
    if ! jq --sort-keys \
        --arg source_hash "$source_hash" \
        --arg surface "$surface" '
        if .bomFormat != "CycloneDX" then
            error("bomFormat is not CycloneDX")
        else . end
        | .components = ((.components // []) | sort_by(."bom-ref" // .name))
        | .components[] |= (
            if (.["bom-ref"] == null or .["bom-ref"] == "") then
                error("component missing bom-ref: " + (.name // "unknown"))
            else . end
          )
        | if $source_hash != "" then
            .metadata.properties = (
              ((.metadata.properties // []) | map(select(.name != "gadnet:source-sha256" and .name != "gadnet:surface")))
              + [
                  { "name": "gadnet:source-sha256", "value": $source_hash },
                  { "name": "gadnet:surface",       "value": $surface     }
                ]
            )
          else . end
    ' "$sbom_file" > "$tmp"; then
        warn "  SBOM $surface failed schema enforcement"
        rm -f "$tmp"
        return 1
    fi
    mv "$tmp" "$sbom_file"

    _sbom_slhdsa_sign "$sbom_file"

    local component_count
    component_count=$(jq '.components | length' "$sbom_file")
    info "  SBOM $surface: $component_count components -> $sbom_file"
}

_sbom_slhdsa_sign() {
    local sbom_file="$1"
    [[ -n "${GADNET_SLHDSA_SIGN_KEY:-}" ]] || return 0
    command -v openssl >/dev/null 2>&1 || return 0
    if openssl pkeyutl -sign \
            -inkey "$GADNET_SLHDSA_SIGN_KEY" \
            -rawin -in "$sbom_file" \
            -out  "${sbom_file}.slhdsa.sig" 2>/dev/null; then
        info "  SBOM signature: ${sbom_file##*/}.slhdsa.sig"
    else
        warn "  SBOM SLH-DSA signing failed for ${sbom_file##*/} — sidecar omitted"
        rm -f "${sbom_file}.slhdsa.sig"
    fi
}

_sbom_detect_python_cmd() {
    local root venv_py
    for root in "${PROJECT_ROOT:-$(pwd)}" "${GADNET_MAIN_CHECKOUT:-}"; do
        [[ -n "$root" ]] || continue
        venv_py="$root/.sbom-venv-linux/bin/python3"
        if [[ -x "$venv_py" ]] && "$venv_py" -m cyclonedx_py --help >/dev/null 2>&1; then
            printf '%s' "$venv_py"; return 0
        fi
    done
    if python3 -m cyclonedx_py --help >/dev/null 2>&1; then
        printf 'python3'; return 0
    fi
    return 1
}

_sbom_detect_syft_cmd() {
    if command -v syft >/dev/null 2>&1; then
        printf 'syft'; return 0
    fi
    if [[ -x "$HOME/.local/bin/syft" ]]; then
        printf '%s' "$HOME/.local/bin/syft"; return 0
    fi
    return 1
}

_sbom_detect_npm_cli() {
    local root="${PROJECT_ROOT:-$(pwd)}"
    local scripts_dir="$root/scripts"

    local tool_dir pkg_json
    for tool_dir in "${GADNET_SBOM_NPM_DIR:-$root/.sbom-npm}" "$scripts_dir"; do
        pkg_json="$tool_dir/node_modules/@cyclonedx/cyclonedx-npm/package.json"
        if command -v node >/dev/null 2>&1 && [[ -f "$pkg_json" ]]; then
            local bin_rel
            bin_rel=$(node -e '
                const p = require(process.argv[1]);
                const bin = p.bin;
                if (!bin) { process.exit(1); }
                const rel = typeof bin === "string" ? bin : (bin["cyclonedx-npm"] || Object.values(bin)[0]);
                if (!rel) { process.exit(1); }
                process.stdout.write(rel);
            ' "$pkg_json" 2>/dev/null) || bin_rel=""
            if [[ -n "$bin_rel" ]]; then
                local cli_abs="$tool_dir/node_modules/@cyclonedx/cyclonedx-npm/$bin_rel"
                if [[ -f "$cli_abs" ]]; then
                    printf 'node %s' "$cli_abs"
                    return 0
                fi
            fi
        fi
    done

    if command -v npx >/dev/null 2>&1 \
        && (cd "$scripts_dir" && npx --no-install @cyclonedx/cyclonedx-npm --help >/dev/null 2>&1); then
        printf 'npx --no-install @cyclonedx/cyclonedx-npm'
        return 0
    fi

    return 1
}

generate_sbom_python() {
    local version="$1"
    local sbom_file="${SBOM_OUTPUT_DIR}/sbom-python-${version}.json"
    local requirements_file="${PROJECT_ROOT:-$(pwd)}/requirements.lock"
    if [[ ! -f "$requirements_file" ]]; then
        warn "  requirements.lock missing - falling back to requirements.txt."
        warn "  The SBOM will omit transitive dependencies; run: sh scripts/lock_regen.sh"
        requirements_file="${PROJECT_ROOT:-$(pwd)}/requirements.txt"
    fi

    log "  Generating Python SBOM..."

    local py_cmd
    if ! py_cmd=$(_sbom_detect_python_cmd); then
        warn "  cyclonedx-bom not installed on host (pip install cyclonedx-bom). Skipping Python SBOM."
        return 1
    fi

    if [[ ! -f "$requirements_file" ]]; then
        warn "  requirements.txt not found at $requirements_file"
        return 1
    fi

    local _cdx_err
    _cdx_err=$(mktemp)
    "$py_cmd" -m cyclonedx_py requirements \
        --output-format JSON \
        --spec-version "$SBOM_SCHEMA_VERSION" \
        --output-file "$sbom_file" \
        "$requirements_file" >/dev/null 2>"$_cdx_err" || {
            warn "  cyclonedx-py failed; Python SBOM not generated"
            [ -s "$_cdx_err" ] && warn "    $(tail -n 3 "$_cdx_err")"
            rm -f "$_cdx_err"
            return 1
        }
    rm -f "$_cdx_err"

    _sbom_finalize "$sbom_file" "python" "$requirements_file"
}

generate_sbom_alpine() {
    local version="$1"
    local sbom_file="${SBOM_OUTPUT_DIR}/sbom-alpine-${version}.json"

    log "  Generating Alpine SBOM..."

    local syft_cmd
    if ! syft_cmd=$(_sbom_detect_syft_cmd); then
        warn "  syft not installed on host (see scripts/deployment/README.md). Skipping Alpine SBOM."
        return 1
    fi

    if [[ -z "${MOUNT_DIR:-}" ]] || [[ ! -d "$MOUNT_DIR" ]]; then
        warn "  MOUNT_DIR not set or not a directory; Alpine SBOM requires a mounted image"
        return 1
    fi

    if command -v mountpoint >/dev/null 2>&1; then
        if ! mountpoint -q "$MOUNT_DIR"; then
            warn "  $MOUNT_DIR is not a mountpoint — Alpine SBOM must run before cleanup_and_finalize unmounts the rootfs"
            return 1
        fi
    fi
    if [[ ! -f "$MOUNT_DIR/lib/apk/db/installed" ]]; then
        warn "  $MOUNT_DIR/lib/apk/db/installed is missing — Alpine SBOM cannot enumerate apk packages"
        return 1
    fi

    "$syft_cmd" packages "dir:${MOUNT_DIR}" \
        --select-catalogers -linux-kernel-cataloger \
        -o "cyclonedx-json@${SBOM_SCHEMA_VERSION}=${sbom_file}" \
        --quiet >/dev/null 2>&1 || {
            warn "  syft failed; Alpine SBOM not generated"
            return 1
        }

    jq '
        if any(.components[]?; (.purl // "") | startswith("pkg:apk/alpine/linux-rpi@")) then
            .components = [
                .components[]?
                | select(((.purl // "") | startswith("pkg:generic/linux-kernel@")) | not)
            ]
        else
            .
        end
    ' "$sbom_file" > "$sbom_file.kernel.tmp" || return 1
    mv "$sbom_file.kernel.tmp" "$sbom_file" || return 1

    local pkg_conf="${PROJECT_ROOT:-$(pwd)}/config/package-requirements.conf"
    local alpine_pkgs="${PROJECT_ROOT:-$(pwd)}/image/build-lib/alpine-packages.sh"
    local native_conf="${PROJECT_ROOT:-$(pwd)}/config/llama-runtime.conf"
    local native_binary="$MOUNT_DIR/usr/local/bin/llama-server"
    if [[ -f "$native_conf" && -f "$native_binary" ]]; then
        # shellcheck source=../../config/llama-runtime.conf
        source "$native_conf"
        local native_hash
        native_hash=$(sha256sum "$native_binary" | awk '{print $1}')
        jq --arg version "$LLAMA_RUNTIME_VERSION" --arg digest "$native_hash" \
            --arg commit "$LLAMA_RUNTIME_COMMIT" '
            ("pkg:github/ggml-org/llama.cpp@" + $version) as $purl
            | .components += [{type: "application", name: "llama.cpp", version: $version,
                purl: $purl, "bom-ref": $purl,
                hashes: [{alg: "SHA-256", content: $digest}],
                licenses: [{license: {id: "MIT"}}],
                externalReferences: [{type: "vcs",
                    url: ("https://github.com/ggml-org/llama.cpp/tree/" + $commit)}]}]
        ' "$sbom_file" > "$sbom_file.native.tmp" || return 1
        mv "$sbom_file.native.tmp" "$sbom_file"
    fi
    local piper_conf="${PROJECT_ROOT:-$(pwd)}/config/piper-runtime.conf"
    local piper_binary="$MOUNT_DIR/usr/local/bin/piper"
    if [[ -f "$piper_conf" && -f "$piper_binary" ]]; then
        source "$piper_conf"
        local piper_hash
        piper_hash=$(sha256sum "$piper_binary" | awk '{print $1}')
        jq --arg version "$PIPER_RUNTIME_VERSION" --arg digest "$piper_hash" '
            ("pkg:github/OHF-Voice/piper1-gpl@v" + $version) as $purl
            | .components += [{type: "application", name: "piper-tts", version: $version,
                purl: $purl, "bom-ref": $purl,
                hashes: [{alg: "SHA-256", content: $digest}],
                licenses: [{license: {id: "GPL-3.0-or-later"}}],
                externalReferences: [{type: "vcs",
                    url: ("https://github.com/OHF-Voice/piper1-gpl/tree/v" + $version)}]}]
        ' "$sbom_file" > "$sbom_file.piper.tmp" || return 1
        mv "$sbom_file.piper.tmp" "$sbom_file" || return 1
    fi
    local whisper_conf="${PROJECT_ROOT:-$(pwd)}/config/whisper-runtime.conf"
    local whisper_binary="$MOUNT_DIR/usr/local/bin/whisper-cli"
    if [[ -f "$whisper_conf" && -f "$whisper_binary" ]]; then
        source "$whisper_conf"
        local whisper_hash
        whisper_hash=$(sha256sum "$whisper_binary" | awk '{print $1}')
        jq --arg version "$WHISPER_RUNTIME_VERSION" --arg digest "$whisper_hash" '
            ("pkg:github/ggml-org/whisper.cpp@v" + $version) as $purl
            | .components += [{type: "application", name: "whisper.cpp", version: $version,
                purl: $purl, "bom-ref": $purl,
                hashes: [{alg: "SHA-256", content: $digest}],
                licenses: [{license: {id: "MIT"}}],
                externalReferences: [{type: "vcs",
                    url: ("https://github.com/ggml-org/whisper.cpp/tree/v" + $version)}]}]
        ' "$sbom_file" > "$sbom_file.whisper.tmp" || return 1
        mv "$sbom_file.whisper.tmp" "$sbom_file" || return 1
    fi
    _sbom_finalize "$sbom_file" "alpine" "$pkg_conf" "$alpine_pkgs" "$native_conf" "$piper_conf" "$whisper_conf" || return 1

    local component_count
    component_count=$(jq '.components | length' "$sbom_file" 2>/dev/null || echo 0)
    if [[ "$component_count" == "0" ]]; then
        warn "  Alpine SBOM has 0 components — mount may have been torn down before syft ran; refusing to ship an empty manifest"
        rm -f "$sbom_file" "${sbom_file}.slhdsa.sig"
        return 1
    fi
}

generate_sbom_alpine_pre_unmount() {
    if [[ "${SBOM_SKIP:-0}" == "1" ]]; then
        if [[ "${GADNET_RELEASE_BUILD:-0}" = "1" ]]; then
            warn "SBOM_SKIP=1 is forbidden when GADNET_RELEASE_BUILD=1"
            return 1
        fi
        return 0
    fi

    mkdir -p "$SBOM_OUTPUT_DIR"
    _sbom_preserve_history || return 1

    if ! command -v jq >/dev/null 2>&1; then
        warn "  jq not installed; Alpine SBOM cannot be finalized pre-unmount"
        return 1
    fi

    local version
    version=$(_sbom_project_version)
    if [[ -z "$version" ]] || [[ "$version" == "unknown" ]]; then
        warn "  Project version could not be resolved from pyproject.toml; Alpine SBOM skipped"
        return 1
    fi

    local epoch
    epoch=$(_sbom_source_date_epoch)
    export SOURCE_DATE_EPOCH="$epoch"

    _sbom_bootstrap_if_needed

    if generate_sbom_alpine "$version"; then
        export GADNET_SBOM_ALPINE_DONE=1
        return 0
    fi
    return 1
}

generate_sbom_pwa() {
    local version="$1"
    local sbom_file="${SBOM_OUTPUT_DIR}/sbom-pwa-${version}.json"
    local scripts_dir="${PROJECT_ROOT:-$(pwd)}/scripts"

    log "  Generating PWA SBOM..."

    if [[ ! -f "${scripts_dir}/package-lock.json" ]]; then
        warn "  scripts/package-lock.json not found; PWA SBOM skipped"
        return 1
    fi

    local npm_cli
    if ! npm_cli=$(_sbom_detect_npm_cli); then
        warn "  @cyclonedx/cyclonedx-npm not runnable (run: bash scripts/wsl_bootstrap_sbom.sh, or install node). Skipping PWA SBOM."
        return 1
    fi

    # shellcheck disable=SC2086
    (cd "$scripts_dir" && $npm_cli \
        --package-lock-only \
        --output-format JSON \
        --spec-version "$SBOM_SCHEMA_VERSION" \
        --output-file "$sbom_file" \
        >/dev/null 2>&1) || {
            warn "  cyclonedx-npm failed; PWA SBOM not generated"
            return 1
        }

    _sbom_finalize "$sbom_file" "pwa" "${scripts_dir}/package-lock.json"
}

generate_sbom_condensed() {
    local version="$1"
    local out_file="${SBOM_OUTPUT_DIR}/sbom-condensed-${version}.json"

    log "  Generating condensed device inventory..."

    local tmp
    tmp=$(mktemp)
    echo '[]' > "$tmp"

    local surface src merged
    for surface in python pwa alpine; do
        src="${SBOM_OUTPUT_DIR}/sbom-${surface}-${version}.json"
        [ -f "$src" ] || { warn "    ${surface} SBOM absent - inventory will omit it"; continue; }

        merged=$(mktemp)
        jq --arg surface "$surface" --slurpfile prev "$tmp" '
            [ .components[]?
              | select(.purl != null and .purl != "")
              | { purl: .purl,
                  name: (.name // ""),
                  version: .version,
                  type: (.type // "library"),
                  locations: ([(.properties // [])[] | select(.name | test("^syft:location:[0-9]+:path$")) | .value] | unique),
                  surface: $surface } ] as $new
            | $prev[0] + $new
        ' "$src" > "$merged" || { rm -f "$merged"; continue; }
        mv "$merged" "$tmp"
    done

    jq -n --slurpfile c "$tmp" --arg version "$version" \
          --arg generated "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '{
        version: $version,
        generated: $generated,
        components: ($c[0] // [] | sort_by(.surface, .purl))
    }' > "$out_file" || { rm -f "$tmp"; return 1; }

    rm -f "$tmp"

    local count
    count=$(jq '.components | length' "$out_file")
    if [ "$count" -eq 0 ]; then
        error "  Condensed inventory has 0 components - refusing to ship it"
        rm -f "$out_file"
        return 1
    fi

    info "  SBOM condensed: ${count} components -> ${out_file}"
    return 0
}

generate_sbom_root() {
    local version="$1"
    local root_file="${SBOM_OUTPUT_DIR}/sbom-${version}.json"
    local timestamp_epoch="$2"
    local timestamp_iso
    timestamp_iso=$(date -u -d "@${timestamp_epoch}" +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || \
                    date -u -r "${timestamp_epoch}" +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || \
                    echo "1970-01-01T00:00:00Z")
    local serial
    serial=$(python3 -c "import uuid, hashlib; h = hashlib.sha256(b'gadnet-${version}').hexdigest()[:32]; print('urn:uuid:' + h[0:8] + '-' + h[8:12] + '-' + h[12:16] + '-' + h[16:20] + '-' + h[20:32])")

    log "  Generating root SBOM (composition)..."

    local surface aggregate="complete"
    local refs=()
    for surface in python alpine pwa; do
        if [[ -s "${SBOM_OUTPUT_DIR}/sbom-${surface}-${version}.json" ]]; then
            refs+=("./sbom-${surface}-${version}.json")
        else
            aggregate="incomplete"
        fi
    done
    local references
    references=$(jq -cn --args '$ARGS.positional | map({type: "bom", url: .})' "${refs[@]}") || return 1

    cat > "$root_file" <<EOF
{
  "bomFormat": "CycloneDX",
  "specVersion": "${SBOM_SCHEMA_VERSION}",
  "version": 1,
  "serialNumber": "${serial}",
  "metadata": {
    "timestamp": "${timestamp_iso}",
    "component": {
      "type": "application",
      "bom-ref": "pkg:gadnet/gadnet@${version}",
      "name": "gadnet",
      "version": "${version}",
      "supplier": { "name": "${SBOM_SUPPLIER_NAME}", "url": ["${SBOM_SUPPLIER_URL}"] },
      "licenses": [{ "license": { "id": "AGPL-3.0-only" } }]
    },
    "tools": [
      { "vendor": "gadnet.pl", "name": "sbom-generator.sh", "version": "1.0" }
    ]
  },
  "components": [],
  "externalReferences": ${references},
  "compositions": [
    {
      "aggregate": "${aggregate}",
      "assemblies": ["pkg:gadnet/gadnet@${version}"]
    }
  ]
}
EOF

    _sbom_finalize "$root_file" "root"
}

_sbom_detect_grype_dir() {
    local lib="${PROJECT_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
    lib="${lib}/scripts/lib/find-grype.sh"
    if [[ -r "$lib" ]]; then
        # shellcheck source=../../scripts/lib/find-grype.sh
        . "$lib"
        gadnet_find_grype_dir
        return $?
    fi
    local found
    if found=$(command -v grype 2>/dev/null); then
        printf '%s' "$(dirname "$found")"
        return 0
    fi
    if [[ -x "$HOME/.local/bin/grype" ]]; then
        printf '%s' "$HOME/.local/bin"
        return 0
    fi
    return 1
}

_sbom_scan_cve_report() {
    local version="$1"
    shift
    local root="${PROJECT_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
    local scanner="${root}/scripts/sbom_vex_report.py"
    local out_file="${SBOM_OUTPUT_DIR}/cve-${version}.json"

    if [[ ! -f "$scanner" ]]; then
        warn "    ${scanner##*/} not found; CVE report not generated"
        return 1
    fi

    local grype_dir
    if ! grype_dir=$(_sbom_detect_grype_dir); then
        return 3
    fi

    local py
    py=$(_sbom_detect_python_cmd) || py="python3"

    # shellcheck disable=SC2086
    if ! PATH="${grype_dir}:${PATH}" "$py" "$scanner" \
            --version "$version" \
            --artifacts-dir "$SBOM_OUTPUT_DIR" \
            --output "$out_file" \
            ${SBOM_CVE_REPORT_ARGS:-} "$@"; then
        warn "    CVE report generation failed for version ${version}"
        rm -f "$out_file" "${out_file}.slhdsa.sig"
        return 1
    fi

    if [[ ! -s "$out_file" ]]; then
        warn "    CVE report is empty: $out_file"
        rm -f "$out_file"
        return 1
    fi
    return 0
}

generate_cve_report() {
    local version="$1"
    local out_file="${SBOM_OUTPUT_DIR}/cve-${version}.json"

    log "  Generating CVE report (VEX-lite, purl-keyed)..."

    local rc=0
    _sbom_scan_cve_report "$version" --include-history || rc=$?
    if [[ "$rc" == "3" ]]; then
        if [[ "${GADNET_RELEASE_BUILD:-0}" == "1" ]]; then
            warn "    grype not installed; a release build must ship cve-${version}.json (see scripts/deployment/README.md)"
            return 1
        fi
        warn "    grype not installed; CVE report skipped (required for GADNET_RELEASE_BUILD=1)"
        return 0
    elif [[ "$rc" != "0" ]]; then
        return 1
    fi

    _sbom_slhdsa_sign "$out_file"

    local finding_count
    finding_count=$(jq '[.vulnerabilities[]? | length] | add // 0' "$out_file" 2>/dev/null || echo "?")
    info "  CVE report: ${finding_count} finding(s) -> $out_file"
}

_sbom_bootstrap_if_needed() {
    [[ "${SBOM_SKIP:-0}" == "1" ]] && return 0
    [[ "${GADNET_RELEASE_BUILD:-0}" == "1" ]] && return 0

    local bootstrap="${PROJECT_ROOT:-$(pwd)}/scripts/wsl_bootstrap_sbom.sh"
    if [[ ! -x "$bootstrap" ]]; then
        return 0
    fi

    local missing=0
    _sbom_detect_python_cmd >/dev/null 2>&1 || missing=1
    _sbom_detect_syft_cmd   >/dev/null 2>&1 || missing=1
    _sbom_detect_npm_cli    >/dev/null 2>&1 || missing=1
    if declare -F _dependency_audit_python >/dev/null; then
        _dependency_audit_python >/dev/null 2>&1 || missing=1
    fi
    [[ "$missing" == "0" ]] && return 0

    log "  SBOM toolchain incomplete; running scripts/wsl_bootstrap_sbom.sh..."
    if bash "$bootstrap"; then
        log "  Bootstrap completed."
    else
        warn "  Bootstrap exited non-zero; downstream SBOM steps may still fail."
    fi
}

generate_sbom_all() {
    if [[ "${SBOM_SKIP:-0}" == "1" ]]; then
        if [[ "${GADNET_RELEASE_BUILD:-0}" = "1" ]]; then
            warn "SBOM_SKIP=1 is forbidden when GADNET_RELEASE_BUILD=1 (release artifact must ship with SBOMs)"
            return 1
        fi
        warn "SBOM_SKIP=1 set; skipping SBOM generation"
        return 0
    fi

    _sbom_bootstrap_if_needed

    log "Generating CycloneDX ${SBOM_SCHEMA_VERSION} SBOMs..."

    mkdir -p "$SBOM_OUTPUT_DIR"
    _sbom_preserve_history || return 1

    local version
    version=$(_sbom_project_version)
    if [[ -z "$version" ]] || [[ "$version" == "unknown" ]]; then
        warn "  Project version could not be resolved from pyproject.toml"
        return 1
    fi

    local epoch
    epoch=$(_sbom_source_date_epoch)
    export SOURCE_DATE_EPOCH="$epoch"

    if ! command -v jq >/dev/null 2>&1; then
        warn "  jq not installed on host; SBOM finalization (sort+validate) cannot run"
        return 1
    fi

    local any_failed=0
    generate_sbom_python "$version" || any_failed=1
    if [[ "${GADNET_SBOM_ALPINE_DONE:-0}" == "1" ]]; then
        log "  Alpine SBOM already generated pre-unmount; skipping."
    else
        generate_sbom_alpine "$version" || any_failed=1
    fi
    generate_sbom_pwa    "$version" || any_failed=1
    generate_sbom_root   "$version" "$epoch" || any_failed=1
    generate_sbom_condensed "$version" || any_failed=1
    generate_cve_report "$version" || any_failed=1

    if [[ "$any_failed" == "1" ]]; then
        warn "One or more SBOMs did not generate; see warnings above."
        warn "Set SBOM_SKIP=1 to bypass if toolchain is unavailable in this environment."
        return 1
    fi

    log "All SBOMs emitted to $SBOM_OUTPUT_DIR"
    _sbom_prune_old_releases "$version"
}

_sbom_preserve_history() {
    local root="${PROJECT_ROOT:-$(pwd)}"
    python3 "$root/scripts/sbom_history.py" --artifacts-dir "$SBOM_OUTPUT_DIR"
}

_sbom_prune_old_releases() {
    local version="$1"
    local root="${PROJECT_ROOT:-$(pwd)}"
    python3 "$root/scripts/sbom_prune.py" \
        --artifacts-dir "$SBOM_OUTPUT_DIR" --current-version "$version" \
        || warn "  Old SBOM releases were not pruned (sbom_prune.py failed)"
}

