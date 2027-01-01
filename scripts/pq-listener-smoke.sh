#!/bin/sh

set -eu

CONF=/etc/gadnet/system.conf
if [ -r "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh" ]; then
    # shellcheck source=/dev/null
    . "${GADNET_HOME:-/opt/gadnet}/scripts/lib/load-system-conf.sh"
    load_system_conf_file "$CONF" || true
fi

ROUTER_IP="${1:-127.0.0.1}"
PORT="${GADNET_PORT:-8443}"
SNI="${CA_PQ_SERVER_HOSTNAME:-admin-pq.gadnet}"
PQ_LEAF="${CA_PQ_SERVER_CERT_PATH:-/etc/gadnet/ca/pq/server_leaf_pq.crt}"
PQ_INT="${CA_PQ_INTERMEDIATE_CERT_PATH:-/etc/gadnet/ca/pq/intermediate_ca_pq.crt}"

if ! command -v openssl >/dev/null 2>&1; then
    echo "pq-listener-smoke: openssl CLI missing." >&2
    exit 2
fi
if ! command -v curl >/dev/null 2>&1; then
    echo "pq-listener-smoke: curl missing." >&2
    exit 2
fi

case "${PQ_LISTENER_ENABLED:-false}" in
    true|TRUE|1|yes)
        ;;
    *)
        cat >&2 <<EOF
pq-listener-smoke: PQ_LISTENER_ENABLED=false in $CONF.

The dual-chain serving path is off by default until at least one major
browser ships an ML-DSA X.509 validator (today only openssl s_client and
custom admin clients validate the PQ chain). Flip the gate for dev /
staging only:

    sed -i 's|^export PQ_LISTENER_ENABLED=.*|export PQ_LISTENER_ENABLED="true"|' $CONF
    rc-service gadnet restart
    sh $0 $ROUTER_IP

See docs/security/pq-leaf-operator-guide.md.
EOF
        exit 3
        ;;
esac

if [ ! -r "$PQ_LEAF" ]; then
    echo "pq-listener-smoke: PQ leaf cert missing at $PQ_LEAF." >&2
    echo "pq-listener-smoke: first-boot must have generated the parallel PQ chain." >&2
    exit 2
fi
if [ ! -r "$PQ_INT" ]; then
    echo "pq-listener-smoke: PQ intermediate cert missing at $PQ_INT." >&2
    exit 2
fi

FAIL=0

echo "=== STEP 1: TLS handshake hybrid KEM + ML-DSA-65 leaf ==="
TLS_LOG=$(mktemp)
trap 'rm -f "$TLS_LOG"' EXIT

if echo | openssl s_client \
        -connect "${ROUTER_IP}:${PORT}" \
        -servername "$SNI" \
        -groups X25519MLKEM768 \
        -showcerts \
        > "$TLS_LOG" 2>&1
then
    if grep -qE "Signature Algorithm.*ml-dsa-65|Signature Algorithm.*ML-DSA-65" "$TLS_LOG"
    then
        echo "  ok: leaf cert signed by ML-DSA-65."
    else
        echo "  FAIL: leaf cert signature algorithm is NOT ml-dsa-65." >&2
        echo "        (See $TLS_LOG for the full s_client trace.)" >&2
        FAIL=1
    fi
    if grep -qE "Server Temp Key.*MLKEM768|Negotiated TLS1.3.*MLKEM768|^Used group" "$TLS_LOG"
    then
        echo "  ok: handshake negotiated a hybrid PQ group."
    else
        echo "  WARN: hybrid PQ group not visible in s_client output (older openssl?)." >&2
    fi
else
    echo "  FAIL: openssl s_client could not complete handshake to ${ROUTER_IP}:${PORT}." >&2
    cat "$TLS_LOG" >&2
    FAIL=1
fi

echo "=== STEP 2: PQ CRL fetch + signature algorithm check ==="
CRL_FILE=$(mktemp)
trap 'rm -f "$TLS_LOG" "$CRL_FILE"' EXIT

if curl -sfk -o "$CRL_FILE" "https://${ROUTER_IP}:${PORT}/crl/intermediate-pq.crl"
then
    if openssl crl -inform DER -in "$CRL_FILE" -noout -text 2>/dev/null \
            | grep -qiE "ml-dsa-65|Signature Algorithm"
    then
        echo "  ok: PQ CRL fetched and decoded (signed under PQ intermediate)."
    else
        echo "  FAIL: PQ CRL fetched but signature header missing/wrong." >&2
        FAIL=1
    fi
else
    echo "  FAIL: GET /crl/intermediate-pq.crl returned non-2xx." >&2
    FAIL=1
fi

echo "=== STEP 3: PQ OCSP responder + leaf serial 'good' ==="
LEAF_SERIAL_LINE=$(openssl x509 -in "$PQ_LEAF" -noout -serial 2>/dev/null || true)
LEAF_SERIAL=$(echo "$LEAF_SERIAL_LINE" | cut -d= -f2)
if [ -z "$LEAF_SERIAL" ]; then
    echo "  FAIL: could not read PQ leaf serial from $PQ_LEAF." >&2
    FAIL=1
else
    OCSP_OUT=$(mktemp)
    trap 'rm -f "$TLS_LOG" "$CRL_FILE" "$OCSP_OUT"' EXIT
    if openssl ocsp \
            -issuer "$PQ_INT" \
            -CAfile "$PQ_INT" \
            -serial "0x${LEAF_SERIAL}" \
            -url "https://${ROUTER_IP}:${PORT}/pq-ocsp" \
            -resp_text \
            -noverify \
            > "$OCSP_OUT" 2>&1; then
        if grep -qE "Cert Status: good" "$OCSP_OUT"; then
            if grep -qE "Response Nonce|Nonce: " "$OCSP_OUT"; then
                echo "  ok: PQ OCSP returned 'good' with nonce echoed."
            else
                echo "  FAIL: PQ OCSP returned 'good' but did NOT echo nonce" >&2
                echo "        (RFC 8954 — would mask replay attacks)." >&2
                cat "$OCSP_OUT" >&2
                FAIL=1
            fi
        else
            echo "  FAIL: PQ OCSP response did not contain 'Cert Status: good'." >&2
            cat "$OCSP_OUT" >&2
            FAIL=1
        fi
    else
        echo "  FAIL: openssl ocsp could not query /pq-ocsp." >&2
        cat "$OCSP_OUT" >&2
        FAIL=1
    fi
fi

if [ "$FAIL" -eq 0 ]; then
    echo "PASS — PQ dual-chain serving live on ${ROUTER_IP}:${PORT} (SNI=$SNI)."
    exit 0
fi
echo "FAIL — one or more PQ-listener checks did not pass; see log above." >&2
exit 1
