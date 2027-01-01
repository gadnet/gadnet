#!/bin/bash
# shellcheck disable=SC2034

: "${GADNET_PUBLISH:=auto}"
: "${GADNET_PUBLISH_CHANNEL:=stable}"
: "${GADNET_VPS_HOST:=updates.gadnet.pl}"
: "${GADNET_VPS_USER:=root}"
: "${GADNET_VPS_HOSTKEY:=SHA256:RCE33fT5W2orXJcMHYp/iCSDFTDKR7wBemBRysY2OIY}"
: "${GADNET_VPS_REMOTE_DIR:=/root/gadnet-publish}"
: "${GADNET_RELEASE_KEY_NAME:=release-prod-slhdsa-priv.pem}"
: "${GADNET_SIGN_IMAGE:=alpine:3.24}"

PUBLISH_OUTCOME="skipped"

_rp_info() { if declare -F info >/dev/null; then info "$*"; else printf '%s\n' "$*"; fi; }
_rp_err() { if declare -F error >/dev/null; then error "$*"; else printf 'ERROR: %s\n' "$*" >&2; fi; }

_rp_is_gitbash() { [[ "$(uname -s 2>/dev/null)" == MINGW* || "$(uname -s 2>/dev/null)" == MSYS* ]]; }
_rp_is_wsl() { grep -qi microsoft /proc/version 2>/dev/null; }

_rp_docker_path() {
    if _rp_is_gitbash; then cygpath -m "$1"; else printf '%s' "$1"; fi
}

_rp_windows_path() {
    if _rp_is_gitbash; then
        cygpath -w "$1"
    elif _rp_is_wsl; then
        wslpath -w "$1"
    else
        printf '%s' "$1"
    fi
}

_rp_putty_dir() {
    local d
    for d in "${GADNET_PUTTY_DIR:-}" "/mnt/c/Program Files/PuTTY" "/c/Program Files/PuTTY"; do
        [[ -n "$d" && -x "$d/plink.exe" && -x "$d/pscp.exe" ]] && {
            printf '%s' "$d"
            return 0
        }
    done
    return 1
}

_rp_transport() {
    if [[ -n "${GADNET_VPS_TRANSPORT:-}" ]]; then
        printf '%s' "$GADNET_VPS_TRANSPORT"
    elif _rp_putty_dir >/dev/null; then
        printf 'putty'
    else
        printf 'openssh'
    fi
}

_rp_remote() {
    case "$(_rp_transport)" in
        putty)
            MSYS_NO_PATHCONV=1 "$(_rp_putty_dir)/plink.exe" -batch -hostkey "$GADNET_VPS_HOSTKEY" \
                "${GADNET_VPS_USER}@${GADNET_VPS_HOST}" "$@"
            ;;
        openssh)
            ssh -o BatchMode=yes "${GADNET_VPS_USER}@${GADNET_VPS_HOST}" "$@"
            ;;
        local)
            bash -c "$*"
            ;;
        *)
            _rp_err "unknown GADNET_VPS_TRANSPORT '$(_rp_transport)'"
            return 1
            ;;
    esac
}

_rp_upload() {
    local src="$1" dst="$2"
    case "$(_rp_transport)" in
        putty)
            "$(_rp_putty_dir)/pscp.exe" -batch -q -hostkey "$GADNET_VPS_HOSTKEY" \
                "$(_rp_windows_path "$src")" "${GADNET_VPS_USER}@${GADNET_VPS_HOST}:${dst}/"
            ;;
        openssh)
            scp -q -o BatchMode=yes "$src" "${GADNET_VPS_USER}@${GADNET_VPS_HOST}:${dst}/"
            ;;
        local)
            cp "$src" "$dst/"
            ;;
    esac
}

_rp_sha256() { sha256sum "$1" | cut -d' ' -f1; }

_rp_manifest_versions() {
    python3 -c 'import json,sys
for r in json.load(open(sys.argv[1], encoding="utf-8")).get("releases", []):
    print(r.get("version", ""))' "$1"
}

_rp_newest_lock() {
    python3 -c 'import json,sys
def key(r):
    return [int(p) if p.isdigit() else 0 for p in str(r.get("version", "")).split("-")[0].split(".")]
rs = json.load(open(sys.argv[1], encoding="utf-8")).get("releases", [])
print((max(rs, key=key).get("requirements_sha256") or "") if rs else "")' "$1"
}

_rp_public_page_ok() {
    local version="$1" url body
    url="${GADNET_PUBLIC_URL:-https://${GADNET_VPS_HOST}}/releases/${GADNET_PUBLISH_CHANNEL}/${version}"
    body="$(curl -fsS --max-time 20 "$url" 2>/dev/null)" || return 1
    [[ "$body" == *"$version"* ]]
}

_rp_shipped_tree_dirty() {
    git -C "$1" status --porcelain -- api router/api scripts image router/system router/scripts router/locale dev/scripts release/ota release/publishing release/server config locale tools LICENSE NOTICE TRADEMARK.md SOURCE.md \
        README.md babel.cfg requirements-dev.txt requirements.lock requirements.txt release/notes \
        ':(exclude)scripts/tools' 2>/dev/null
}

_rp_outside_builder() {
    [[ "$GADNET_PUBLISH" == "auto" && "${GADNET_RELEASE_BUILD:-0}" != "1" ]] &&
        [[ ! -d "$1" && ! -f "$2/$GADNET_RELEASE_KEY_NAME" ]]
}

publish_release_preflight() {
    local version="$1"
    local repo="${PROJECT_ROOT:?PROJECT_ROOT unset}"
    local us_repo="${GADNET_UPDATE_SERVER_REPO:-$repo/../gadnet-strona/update-server}"
    local key_dir="${GADNET_RELEASE_KEY_DIR:-$repo/../gadnet-release-keys}"

    [[ "$GADNET_PUBLISH" == "0" ]] && return 0
    [[ -f "$repo/release/notes/${version}.json" ]] || return 0
    if _rp_outside_builder "$us_repo" "$key_dir"; then
        _rp_info "No release key here: the image is built and not published"
        return 0
    fi

    local problems=() dirty
    dirty="$(_rp_shipped_tree_dirty "$repo")"
    [[ -z "$dirty" ]] ||
        problems+=("uncommitted changes in the shipped tree (the bundle is built from HEAD):"$'\n'"$dirty")
    [[ -f "$us_repo/tools/publish_release.py" ]] ||
        problems+=("update-server checkout not found at $us_repo (set GADNET_UPDATE_SERVER_REPO)")
    [[ -f "$key_dir/$GADNET_RELEASE_KEY_NAME" ]] ||
        problems+=("signing key $key_dir/$GADNET_RELEASE_KEY_NAME not found (set GADNET_RELEASE_KEY_DIR)")
    command -v docker >/dev/null 2>&1 ||
        problems+=("docker is required to sign (OpenSSL 3.5 in $GADNET_SIGN_IMAGE)")
    [[ -f "$us_repo/releases/$GADNET_PUBLISH_CHANNEL/manifest.json" ]] ||
        problems+=("no local releases/$GADNET_PUBLISH_CHANNEL/manifest.json - copy the published channel from the VPS first")

    if [[ -n "${GADNET_CARD_UPDATER_DIR:-}" ]]; then
        python3 "$repo/scripts/tools/card_updater_build_info.py" verify \
            --root "$repo" --output "$GADNET_CARD_UPDATER_DIR" --version "$version" >/dev/null 2>&1 ||
            problems+=("the supplied Card Updater build is missing, stale or damaged")
    elif ! bash "$repo/scripts/tools/build_card_updater.sh" --check-requirements >/dev/null 2>&1; then
        problems+=("Card Updater build tools are missing - run scripts/tools/build_card_updater.sh --check-requirements under Linux/WSL")
    fi

    ((${#problems[@]} == 0)) && return 0
    local p
    for p in "${problems[@]}"; do
        _rp_err "Release preflight: $p"
    done
    _rp_err "release/notes/${version}.json makes this a release build. Fix the above (commit the changes),"
    _rp_err "or build without publishing: GADNET_PUBLISH=0"
    return 1
}

publish_release_after_build() {
    local version="$1"
    local repo="${PROJECT_ROOT:?PROJECT_ROOT unset}"
    local channel="$GADNET_PUBLISH_CHANNEL"
    local us_repo="${GADNET_UPDATE_SERVER_REPO:-$repo/../gadnet-strona/update-server}"
    local key_dir="${GADNET_RELEASE_KEY_DIR:-$repo/../gadnet-release-keys}"
    local notes="$repo/release/notes/${version}.json"
    local required=false
    [[ "$GADNET_PUBLISH" == "1" ]] && required=true

    _rp_fail() {
        PUBLISH_OUTCOME="failed"
        _rp_err "Phase 12: $*"
        return 1
    }
    _rp_skip() {
        if $required; then
            _rp_fail "$* (GADNET_PUBLISH=1)"
            return 1
        fi
        PUBLISH_OUTCOME="skipped"
        _rp_info "Phase 12 skipped: $*"
        return 0
    }

    if [[ "$GADNET_PUBLISH" == "0" ]]; then
        _rp_skip "GADNET_PUBLISH=0"
        return $?
    fi
    if [[ ! -f "$notes" ]]; then
        _rp_skip "no release/notes/${version}.json - a build without notes is not a release"
        return $?
    fi
    if _rp_outside_builder "$us_repo" "$key_dir"; then
        _rp_skip "no release key here"
        return $?
    fi

    local verdict="${CVE_PUBLICATION_VERDICT:-unknown}"
    [[ "$verdict" == "fit" ]] ||
        { _rp_fail "CVE verdict is '$verdict', only 'fit' is published (see audit-reports/cve-autoheal-REFUSED.md)"; return 1; }

    local dirty
    dirty="$(_rp_shipped_tree_dirty "$repo")"
    [[ -z "$dirty" ]] ||
        { _rp_fail "uncommitted changes in the shipped tree - the bundle is built from HEAD and would not match the image:"$'\n'"$dirty"; return 1; }

    local head
    head="$(git -C "$repo" rev-parse --short HEAD)"

    local a
    for a in "cve-${version}.json" "sbom-condensed-${version}.json" "sbom-python-${version}.json" "sbom-pwa-${version}.json"; do
        [[ -s "$repo/artifacts/$a" ]] || { _rp_fail "artifacts/$a is missing - Phase 11 did not produce it"; return 1; }
    done
    [[ -f "$us_repo/tools/publish_release.py" ]] ||
        { _rp_fail "update-server checkout not found at $us_repo (set GADNET_UPDATE_SERVER_REPO)"; return 1; }
    [[ -f "$key_dir/$GADNET_RELEASE_KEY_NAME" ]] ||
        { _rp_fail "signing key $key_dir/$GADNET_RELEASE_KEY_NAME not found (set GADNET_RELEASE_KEY_DIR)"; return 1; }
    command -v docker >/dev/null 2>&1 || { _rp_fail "docker is required to sign (OpenSSL 3.5 in $GADNET_SIGN_IMAGE)"; return 1; }

    local chan_dir="$us_repo/releases/$channel"
    local manifest="$chan_dir/manifest.json"
    [[ -f "$manifest" ]] || { _rp_fail "no local $manifest - copy the published channel from the VPS first"; return 1; }

    local remote_manifest_sha local_manifest_sha
    local_manifest_sha="$(_rp_sha256 "$manifest")"
    remote_manifest_sha="$(_rp_remote sha256sum "${GADNET_VPS_RELEASES_ROOT:-/srv/gadnet-updates/releases}/$channel/manifest.json" 2>/dev/null | cut -d' ' -f1)" ||
        true
    if [[ -z "$remote_manifest_sha" ]]; then
        _rp_fail "cannot read the manifest on ${GADNET_VPS_HOST} - is the SSH key loaded (Pageant / ssh-agent)?"
        return 1
    fi

    if _rp_manifest_versions "$manifest" | grep -qx "$version"; then
        if [[ "${GADNET_REPUBLISH:-}" == "$version" ]]; then
            [[ "$remote_manifest_sha" == "$local_manifest_sha" ]] ||
                { _rp_fail "GADNET_REPUBLISH=$version: sync releases/$channel from the host first"; return 1; }
            _rp_info "Phase 12: GADNET_REPUBLISH=$version - replacing the published $version"
        else
            if [[ "$remote_manifest_sha" == "$local_manifest_sha" ]] && _rp_public_page_ok "$version"; then
                PUBLISH_OUTCOME="published"
                _rp_info "Phase 12: $version is already published on ${GADNET_VPS_HOST} - nothing to do"
                return 0
            fi
            _rp_fail "$version is in the local manifest but not live on the VPS. Resume with bash release/publishing/publish-release.sh --resume $version"
            return 1
        fi
    fi
    if [[ "$remote_manifest_sha" != "$local_manifest_sha" ]]; then
        _rp_fail "local $manifest differs from the VPS copy (local ${local_manifest_sha:0:12}, VPS ${remote_manifest_sha:0:12}); sync releases/$channel from the host before publishing"
        return 1
    fi

    _rp_info "📦 Phase 12: publishing $version (commit $head) to ${GADNET_VPS_HOST}/$channel"
    local work="${OUTPUT_DIR:-$repo/scripts/deployment/build}/release-$version"
    rm -rf "$work"
    mkdir -p "$work"
    local system_bundle_args=() system_sign_args=()
    local system_json="${OUTPUT_DIR:-$repo/scripts/deployment/build}/gadnet-system-$version.json"
    if [[ -s "$system_json" && -s "${system_json%.json}.tar.gz" ]]; then
        cp "$system_json" "${system_json%.json}.tar.gz" "$work/" ||
            { _rp_fail "could not copy the system payload"; return 1; }
        system_bundle_args=(--system-info "$work/gadnet-system-$version.json")
        system_sign_args=(--system-info "/in/gadnet-system-$version.json")
    else
        local lock_now lock_published
        lock_now="$(git -C "$repo" show HEAD:requirements.lock | sha256sum | cut -d' ' -f1)"
        lock_published="$(_rp_newest_lock "$manifest")"
        [[ -z "$lock_published" || "$lock_now" == "$lock_published" ]] ||
            { _rp_fail "requirements.lock changed and there is no system payload at $system_json - rebuild the image"; return 1; }
        _rp_info "   no system payload - $version keeps the routers' current libraries"
    fi

    local bundle_out
    bundle_out="$(python3 "$repo/release/ota/build_update_bundle.py" \
        --version "$version" --ref HEAD --repo "$repo" --output "$work" "${system_bundle_args[@]}")" ||
        { _rp_fail "build_update_bundle.py failed"; return 1; }
    printf '%s\n' "$bundle_out" | sed 's/^/   /'
    local req_sha
    req_sha="$(printf '%s\n' "$bundle_out" | awk '/^requirements_sha256:/ {print $2}')"
    [[ "$req_sha" =~ ^[0-9a-f]{64}$ ]] || { _rp_fail "could not read requirements_sha256 from the bundle tool"; return 1; }
    cp "$repo"/artifacts/{cve,sbom-condensed,sbom-python,sbom-pwa}-"$version".json "$work/"
    cp "$notes" "$work/notes.json"
    cp "$repo/release/publishing/sign_release.py" "$work/"

    local img_mount=() img_args=()
    local img="${OUTPUT_DIR:-$repo/scripts/deployment/build}/${IMAGE_NAME:-gadnet-alpine-rpi5}.img.gz"
    if [[ -s "$img" ]]; then
        img_mount=(-v "$(_rp_docker_path "$(dirname "$img")"):/img:ro")
        img_args=(--image "/img/$(basename "$img")")
        [[ -s "${img%.img.gz}.bmap" ]] && img_args+=(--bmap "/img/$(basename "${img%.img.gz}.bmap")")
    elif $required; then
        _rp_fail "no image at $img - the offline (SD-card) update needs it"
        return 1
    else
        _rp_info "   no image at $img - $version publishes without the offline update image"
    fi
    local tools_args=()
    local tools_dir="${GADNET_CARD_UPDATER_DIR:-$repo/scripts/deployment/build/card-updater/$version}"
    if [[ -z "${GADNET_CARD_UPDATER_DIR:-}" ]] && command -v go >/dev/null 2>&1; then
        bash "$repo/scripts/tools/build_card_updater.sh" "$version" "$tools_dir" ||
            { _rp_fail "build_card_updater.sh failed"; return 1; }
    fi
    if [[ -d "$tools_dir" ]]; then
        python3 "$repo/scripts/tools/card_updater_build_info.py" verify \
            --root "$repo" --output "$tools_dir" --version "$version" ||
            { _rp_fail "Card Updater does not match release sources - rebuild it before publication"; return 1; }
        cp -r "$tools_dir" "$work/card-updater"
        tools_args=(--tools-dir /in/card-updater)
    elif [[ -s "$img" ]]; then
        _rp_fail "system image publication requires a verified Card Updater build for $version"
        return 1
    fi

    local pub_arg=()
    [[ -n "${GADNET_RELEASE_PUBLIC_KEY:-}" ]] && pub_arg=(--public-key "$GADNET_RELEASE_PUBLIC_KEY")
    if ! MSYS_NO_PATHCONV=1 docker run --rm \
        -v "$(_rp_docker_path "$us_repo"):/work" \
        -v "$(_rp_docker_path "$work"):/in:ro" \
        "${img_mount[@]}" \
        -v "$(_rp_docker_path "$key_dir"):/keys:ro" \
        -w /work \
        -e "GADNET_SLHDSA_SIGN_KEY=/keys/$GADNET_RELEASE_KEY_NAME" \
        "$GADNET_SIGN_IMAGE" sh -c 'apk add --no-cache -q python3 openssl >/dev/null && exec python3 /in/sign_release.py "$@"' sign \
        --notes /in/notes.json --version "$version" --channel "$channel" \
        --bundle "/in/gadnet-$version.tar.gz" --artifacts /in \
        --requirements-sha256 "$req_sha" "${pub_arg[@]}" "${system_sign_args[@]}" "${img_args[@]}" "${tools_args[@]}"; then
        _rp_fail "signing failed - nothing was uploaded; the local releases/$channel may hold a half-signed state, restore it from the VPS"
        return 1
    fi

    publish_upload_changed "$version" "$chan_dir" "$work" || return 1

    for _ in 1 2 3 4 5 6; do
        if _rp_public_page_ok "$version"; then
            PUBLISH_OUTCOME="published"
            _rp_info "✅ Phase 12: $version is live - ${GADNET_PUBLIC_URL:-https://${GADNET_VPS_HOST}}/releases/$channel/$version"
            publish_remove_upload_archive "$version" "$work"
            return 0
        fi
        sleep 5
    done
    _rp_fail "files are installed but the public page for $version does not show it (check the service on the VPS)"
    return 1
}

publish_remove_upload_archive() {
    local version="$1" work="$2"
    [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 0
    rm -f -- "$work/publish-$version.tar.gz" ||
        _rp_info "Could not remove the completed upload archive under $work"
}

_rp_channel_sums() {
    (cd "$1" && find . -type f ! -path './lists/*' ! -name '.*' -print0 | LC_ALL=C sort -z |
        xargs -0 -r sha256sum -t | sed 's|  \./|  |')
}

publish_upload_changed() {
    local version="$1" chan_dir="$2" work="$3"
    local channel="$GADNET_PUBLISH_CHANNEL"
    local payload="$work/publish-$version.tar.gz"
    local rdir="$GADNET_VPS_REMOTE_DIR"
    mkdir -p "$work"

    if ! _rp_remote mkdir -p "$rdir" ||
        ! _rp_upload "${PROJECT_ROOT}/release/publishing/vps_install_release.sh" "$rdir"; then
        PUBLISH_OUTCOME="failed"
        _rp_err "Phase 12: cannot reach ${GADNET_VPS_HOST} - signed files are local only; resume with bash release/publishing/publish-release.sh --resume $version"
        return 1
    fi
    local remote_sums="$work/vps.sums"
    if ! _rp_remote bash "$rdir/vps_install_release.sh" --sums "$channel" >"$remote_sums"; then
        PUBLISH_OUTCOME="failed"
        _rp_err "Phase 12: could not list releases/$channel on ${GADNET_VPS_HOST}"
        return 1
    fi
    tr -d '\r' <"$remote_sums" >"$remote_sums.lf" && mv "$remote_sums.lf" "$remote_sums"

    local files
    files="$(_rp_channel_sums "$chan_dir" | grep -vxF -f "$remote_sums" | cut -d' ' -f3- | sort)"
    if [[ -z "$files" ]]; then
        PUBLISH_OUTCOME="failed"
        _rp_err "Phase 12: nothing differs from ${GADNET_VPS_HOST} - the signing run changed no published file"
        return 1
    fi
    grep -qx 'manifest.json' <<<"$files" || {
        PUBLISH_OUTCOME="failed"
        _rp_err "Phase 12: manifest.json on the VPS already matches - refusing to upload files no manifest names"
        return 1
    }
    _rp_info "   uploading $(wc -l <<<"$files") file(s):"
    sed 's/^/     /' <<<"$files"

    (cd "$chan_dir" && xargs -d '\n' sha256sum -t <<<"$files") >"$work/SHA256SUMS"
    (cd "$chan_dir" && tar -czf "$payload" --owner=0 --group=0 -C "$chan_dir" -T - <<<"$files" \
        -C "$work" SHA256SUMS) || {
        PUBLISH_OUTCOME="failed"
        _rp_err "Phase 12: could not pack the upload"
        return 1
    }
    local sha
    sha="$(_rp_sha256 "$payload")"

    if ! _rp_upload "$payload" "$rdir"; then
        PUBLISH_OUTCOME="failed"
        _rp_err "Phase 12: upload to ${GADNET_VPS_HOST} failed - signed files are local only; resume with bash release/publishing/publish-release.sh --resume $version"
        return 1
    fi
    if ! _rp_remote bash "$rdir/vps_install_release.sh" "$rdir/$(basename "$payload")" "$sha" "$channel"; then
        PUBLISH_OUTCOME="failed"
        _rp_err "Phase 12: installation on ${GADNET_VPS_HOST} failed (the VPS script restores the previous files on a failed check)"
        return 1
    fi
    return 0
}
