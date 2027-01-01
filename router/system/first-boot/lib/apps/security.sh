#!/bin/bash

generate_certificates() {
    info "[SECURITY] Generating SSL certificates for gadnet domains..."

    local current_year=$(date +%Y)
    if [ "$current_year" -lt 2024 ] || [ "$current_year" -gt 2030 ]; then
        error "Time appears incorrect: $(date)"
        if { >&9; } 2>/dev/null; then
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] [WARN] Time may be wrong - certificates may be invalid!"
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Current time: $(date)"
        fi
        warn "Certificates generated with incorrect time will cause SSL errors"
    else
        if { >&9; } 2>/dev/null; then
            console_msg "[$(date '+%Y-%m-%d %H:%M:%S %Z')] Generating certificates with time: $(date)"
        fi
    fi

    local cert_dir="${CERT_DIR:-/etc/gadnet/certs}"

    mkdir -p "$cert_dir"
    chmod 750 "$cert_dir"
    chown root:gadnet "$cert_dir"
    info "  [OK] Certificate directory: $cert_dir"

    local ssl_dir="${SSL_DIR:-/etc/gadnet/ssl}"
    if [ ! -d "$ssl_dir" ]; then
        mkdir -p "$ssl_dir"
        chmod 750 "$ssl_dir"
        chown root:gadnet "$ssl_dir"
        info "  [OK] SSL directory: $ssl_dir"
    fi

    if [ -f "$cert_dir/ca.pem" ] || [ -f "$cert_dir/ca.key" ] \
       || [ -f "$cert_dir/ca.crt" ] || [ -f "$cert_dir/ca.conf" ] \
       || [ -f "$cert_dir/ca.srl" ] || [ -f "$cert_dir/ca-cert.pem" ]; then
        info "  [CLEANUP] Removing legacy CA files (now managed by InternalCAManager)..."
        rm -f "$cert_dir/ca.pem" "$cert_dir/ca.key" "$cert_dir/ca.crt" \
              "$cert_dir/ca.conf" "$cert_dir/ca.srl" "$cert_dir/ca-cert.pem" 2>/dev/null
        info "  [OK] Legacy CA files removed"
    fi

    if [ ! -f "$cert_dir/server.key" ]; then
        info "  Generating server private key..."
        info "  (Certificate will be created by API with CA signature)"

        local server_key_algo="${SERVER_KEY_ALGO:-EC-P256}"
        local server_key_desc=""
        case "$server_key_algo" in
            EC-P256|ec-p256|secp256r1|prime256v1)
                openssl ecparam -name prime256v1 -genkey -noout \
                    -out "$cert_dir/server.key"
                server_key_desc="EC P-256"
                ;;
            RSA-4096|rsa-4096)
                openssl genrsa -out "$cert_dir/server.key" 4096
                server_key_desc="RSA 4096 bits"
                ;;
            *)
                warn "  Unknown SERVER_KEY_ALGO=$server_key_algo; falling back to EC-P256"
                openssl ecparam -name prime256v1 -genkey -noout \
                    -out "$cert_dir/server.key"
                server_key_desc="EC P-256 (fallback)"
                ;;
        esac

        chmod 640 "$cert_dir/server.key"
        chown root:gadnet "$cert_dir/server.key"

        info "  [OK] Server private key generated ($server_key_desc)"
        log "INFO" "[OK] Server private key generated at $cert_dir/server.key ($server_key_desc)"
        info "  NOTE: server.pem will be created by API with CA signature"
    else
        log "INFO" "[OK] Server private key already exists at $cert_dir/server.key"
        info "  Server key: $cert_dir/server.key"
        fix_cert_permissions
    fi

    local backup_priv="${BACKUP_SLHDSA_PRIV_KEY_PATH:-/data/encrypted/backup-slhdsa-priv.pem}"
    local backup_pub="${BACKUP_SLHDSA_PUB_KEY_PATH:-/data/encrypted/backup-slhdsa-pub.pem}"
    if [ ! -f "$backup_priv" ]; then
        info "  Generating backup SLH-DSA-SHA2-128s keypair (one-time)..."
        mkdir -p "$(dirname "$backup_priv")"
        if openssl genpkey -algorithm SLH-DSA-SHA2-128s \
                -out "$backup_priv" 2>/dev/null; then
            openssl pkey -in "$backup_priv" -pubout -out "$backup_pub"
            chmod 0400 "$backup_priv"
            chmod 0444 "$backup_pub"
            chown root:gadnet "$backup_priv" "$backup_pub" 2>/dev/null || true
            log "INFO" "[OK] Backup SLH-DSA keypair generated (priv=$backup_priv pub=$backup_pub)"
            info "  [OK] Backup SLH-DSA keypair generated; export $backup_pub off-device for verification"
        else
            warn "  SLH-DSA keygen failed — OpenSSL <3.5 or libcrypto missing FIPS 205"
            warn "  Backup tamper-evidence will be disabled until openssl gains SLH-DSA support"
        fi
    else
        log "INFO" "[OK] Backup SLH-DSA private key already present at $backup_priv"
    fi

    # PQC-A-ext T1-4 — LBU apkovl tamper-evidence pubkey mirror: the signing key
    local apkovl_pubkey_boot="${LBU_APKOVL_PUBKEY_BOOT_PATH:-/media/mmcblk0p1/gadnet/apkovl-pubkey.slhdsa.pem}"
    if [ -f "$backup_pub" ]; then
        local apkovl_pubkey_dir
        apkovl_pubkey_dir="$(dirname "$apkovl_pubkey_boot")"
        if mkdir -p "$apkovl_pubkey_dir" 2>/dev/null; then
            if [ ! -f "$apkovl_pubkey_boot" ] || \
               ! cmp -s "$backup_pub" "$apkovl_pubkey_boot"; then
                if cp "$backup_pub" "$apkovl_pubkey_boot" 2>/dev/null; then
                    chmod 0444 "$apkovl_pubkey_boot" 2>/dev/null || true
                    log "INFO" "[OK] apkovl verifier pubkey mirrored to $apkovl_pubkey_boot"
                    info "  [OK] apkovl verifier pubkey mirrored to boot partition"
                else
                    warn "  Failed to copy apkovl pubkey to $apkovl_pubkey_boot"
                    warn "  overlay-check will skip signature verification at boot"
                fi
            else
                log "INFO" "[OK] apkovl verifier pubkey already current at $apkovl_pubkey_boot"
            fi
        else
            warn "  Cannot create $apkovl_pubkey_dir — boot media not writable?"
        fi
    else
        log "INFO" "Skipping apkovl pubkey mirror — $backup_pub not present"
    fi

    local ca_dir="${GADNET_ETC_DIR:-/etc/gadnet}/ca"
    if [ ! -d "$ca_dir" ]; then
        info "  Creating CA directory for LBU persistence..."
        mkdir -p "$ca_dir"
        touch "$ca_dir/.keep"
        chown root:gadnet "$ca_dir"
        chmod 750 "$ca_dir"
        log "INFO" "[OK] CA directory created with .keep marker: $ca_dir"
        info "  [OK] CA directory created with .keep marker for LBU persistence"
    else
        if [ ! -f "$ca_dir/.keep" ]; then
            touch "$ca_dir/.keep"
            info "  [OK] Added .keep marker to existing CA directory"
        fi
    fi

    local ca_pq_dir="${ca_dir}/pq"
    if [ ! -d "$ca_pq_dir" ]; then
        info "  Creating PQ CA directory for LBU persistence..."
        mkdir -p "$ca_pq_dir"
        touch "$ca_pq_dir/.keep"
        chown root:gadnet "$ca_pq_dir"
        chmod 750 "$ca_pq_dir"
        log "INFO" "[OK] PQ CA directory created with .keep marker: $ca_pq_dir"
        info "  [OK] PQ CA directory created with .keep marker for LBU persistence"
    else
        if [ ! -f "$ca_pq_dir/.keep" ]; then
            touch "$ca_pq_dir/.keep"
            info "  [OK] Added .keep marker to existing PQ CA directory"
        fi
    fi

    local zt_keys_dir="/etc/zt-keys"
    if [ ! -d "$zt_keys_dir" ]; then
        info "  Creating key manager directory..."
        mkdir -p "$zt_keys_dir"
        touch "$zt_keys_dir/.keep"
        chown gadnet:gadnet "$zt_keys_dir"
        chmod 750 "$zt_keys_dir"
        log "INFO" "[OK] Key manager directory created: $zt_keys_dir"
        info "  [OK] Key manager directory: $zt_keys_dir"
    else
        if [ ! -f "$zt_keys_dir/.keep" ]; then
            touch "$zt_keys_dir/.keep"
            info "  [OK] Added .keep marker to existing key manager directory"
        fi
    fi
}

fix_cert_permissions() {
    info "[SECURITY] Checking and fixing SSL certificate permissions..."

    local cert_dir="${CERT_DIR:-/etc/gadnet/certs}"
    local ca_dir="${GADNET_ETC_DIR:-/etc/gadnet}/ca"
    local fixed_count=0

    for dir in "$cert_dir" "$ca_dir"; do
        if [ -d "$dir" ]; then
            chown root:gadnet "$dir" 2>/dev/null
            chmod 750 "$dir" 2>/dev/null
            info "  [OK] Directory $dir: 750 root:gadnet"
        fi
    done

    if [ -d "/etc/zt-keys" ]; then
        chown gadnet:gadnet "/etc/zt-keys" 2>/dev/null
        chmod 750 "/etc/zt-keys" 2>/dev/null
        info "  [OK] Directory /etc/zt-keys: 750 gadnet:gadnet"
    fi

    for key_file in "$cert_dir/server.key" "$cert_dir/setup-ap.key" \
                    "$ca_dir/root_ca.key" "$ca_dir/intermediate_ca.key"; do
        if [ -f "$key_file" ]; then
            chown root:gadnet "$key_file" 2>/dev/null
            chmod 640 "$key_file" 2>/dev/null
            fixed_count=$((fixed_count + 1))
        fi
    done

    for cert_file in "$cert_dir/server.pem" "$cert_dir/setup-ap.pem" \
                     "$ca_dir/root_ca.crt" "$ca_dir/intermediate_ca.crt"; do
        if [ -f "$cert_file" ]; then
            chown root:gadnet "$cert_file" 2>/dev/null
            chmod 644 "$cert_file" 2>/dev/null
            fixed_count=$((fixed_count + 1))
        fi
    done

    for key_file in "/etc/zt-keys/.master.key" "/etc/zt-keys/.salt"; do
        if [ -f "$key_file" ]; then
            chown gadnet:gadnet "$key_file" 2>/dev/null
            chmod 640 "$key_file" 2>/dev/null
            fixed_count=$((fixed_count + 1))
        fi
    done

    local wg_dir="/etc/gadnet/wireguard"
    if [ -d "$wg_dir" ]; then
        chown root:root "$wg_dir" 2>/dev/null
        chmod 700 "$wg_dir" 2>/dev/null
        info "  [OK] Directory $wg_dir: 700 root:root"

        if [ -f "$wg_dir/private.key" ]; then
            chown root:root "$wg_dir/private.key" 2>/dev/null
            chmod 600 "$wg_dir/private.key" 2>/dev/null
            fixed_count=$((fixed_count + 1))
        fi

        if [ -f "$wg_dir/public.key" ]; then
            chown root:root "$wg_dir/public.key" 2>/dev/null
            chmod 644 "$wg_dir/public.key" 2>/dev/null
            fixed_count=$((fixed_count + 1))
        fi
    fi

    if [ $fixed_count -gt 0 ]; then
        log "INFO" "[OK] Fixed permissions on $fixed_count certificate/key files"
    fi
}
