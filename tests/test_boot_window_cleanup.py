import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _expire(backend: str, scenario: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "sh",
            "-eu",
            "-c",
            """
            . ./router/system/init.d/boot-window-cleanup
            . ./scripts/lib/nft-common.sh
            BR_LAN_NAME=br-home
            boot=gadnet:post_admin:boot_window_permit
            deferred=gadnet:iptables_zones:deferred_permissive
            state=$(mktemp -d)
            trap 'rm -rf "$state"' EXIT
            scenario=$2
            if [ "$scenario" != absent ]; then
                touch "$state/boot-1" "$state/boot-2" "$state/deferred"
            fi

            sleep() { touch "$state/retried"; }
            logger() { printf '%s\n' "$*"; }

            clear_permit() {
                touch "$state/delete-called"
                case "$2" in
                    stuck) return 1 ;;
                    retry) [ -f "$state/retried" ] || return 1 ;;
                esac
                case "$1" in
                    "$boot")
                        if [ -f "$state/boot-1" ]; then
                            rm "$state/boot-1"
                        elif [ -f "$state/boot-2" ]; then
                            rm "$state/boot-2"
                        else
                            return 1
                        fi ;;
                    "$deferred")
                        [ -f "$state/deferred" ] || return 1
                        rm "$state/deferred" ;;
                    *) touch "$state/unexpected-delete"; return 99 ;;
                esac
            }

            render_iptables() {
                printf '%s\n' "-A FORWARD -m comment --comment \"$boot:other\" -j ACCEPT"
                for entry in boot-1 boot-2 deferred; do
                    [ -f "$state/$entry" ] || continue
                    tag=$boot
                    [ "$entry" != deferred ] || tag=$deferred
                    printf '%s\n' "-A FORWARD -i br-home -m comment --comment \"$tag\" -j ACCEPT"
                done
            }

            iptables() {
                case "$*" in
                    '-w 2 -S FORWARD')
                        [ "$scenario" != unreadable ] || return 1
                        render_iptables ;;
                    "-w 2 -D FORWARD -i br-home -m comment --comment $boot -j ACCEPT" | \
                    "-w 2 -D FORWARD -i br-home -m comment --comment $deferred -j ACCEPT")
                        clear_permit "${10}" "$scenario" ;;
                    *) touch "$state/unexpected-delete"; return 99 ;;
                esac
            }

            render_nft_boot() {
                [ ! -f "$state/boot-1" ] || printf 'counter accept comment "%s" # handle 1\n' "$boot"
                [ ! -f "$state/boot-2" ] || printf 'counter accept comment "%s" # handle 2\n' "$boot"
                printf 'counter accept comment "%s:other" # handle 4\n' "$boot"
            }

            render_nft_deferred() {
                [ ! -f "$state/deferred" ] || printf 'counter accept comment "%s" # handle 3\n' "$deferred"
            }

            nft() {
                case "$*" in
                    '-a list chain inet gadnet GADNET_BASE_FORWARD') render_nft_boot ;;
                    '-a list chain inet gadnet GADNET_ZONES_FORWARD') render_nft_deferred ;;
                    '-a list chain inet gadnet GADNET_BASE_FORWARD_PRE' | \
                    '-a list chain inet gadnet GADNET_ZONES_FORWARD_LATE') return 1 ;;
                    'delete rule inet gadnet GADNET_BASE_FORWARD handle 1' | \
                    'delete rule inet gadnet GADNET_BASE_FORWARD handle 2')
                        clear_permit "$boot" "$scenario" ;;
                    'delete rule inet gadnet GADNET_ZONES_FORWARD handle 3')
                        clear_permit "$deferred" "$scenario" ;;
                    'list table inet gadnet')
                        [ "$scenario" != unreadable ] || return 1
                        render_nft_boot
                        render_nft_deferred ;;
                    *) touch "$state/unexpected-delete"; return 99 ;;
                esac
            }

            result=0
            _bwc_expire_permits "$1" || result=$?
            test ! -e "$state/unexpected-delete"
            if [ "$scenario" = absent ]; then
                test ! -e "$state/delete-called"
            fi
            if [ "$scenario" != stuck ]; then
                test ! -e "$state/boot-1"
                test ! -e "$state/boot-2"
                test ! -e "$state/deferred"
            fi
            [ ! -f "$state/retried" ] || printf 'retried\n'
            exit "$result"
            """,
            "boot-window-test",
            backend,
            scenario,
        ],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )


@pytest.mark.parametrize("backend", ["iptables", "nftables"])
@pytest.mark.parametrize(
    "scenario", ["absent", "clear", "retry", "stuck", "unreadable"]
)
def test_boot_window_expiry_requires_readback(backend: str, scenario: str) -> None:
    result = _expire(backend, scenario)
    if scenario in {"stuck", "unreadable"}:
        assert result.returncode == 1, result.stderr
        assert "daemon.err" in result.stdout
        assert "could not confirm removal" in result.stdout
        assert "permits absent" not in result.stdout
    else:
        assert result.returncode == 0, result.stderr
        assert "permits absent" in result.stdout
    assert ("retried" in result.stdout) is (
        scenario in {"retry", "stuck", "unreadable"}
    )
