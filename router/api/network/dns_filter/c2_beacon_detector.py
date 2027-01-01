from __future__ import annotations

import statistics
import time
from collections import OrderedDict, deque
from collections.abc import Iterable
from itertools import pairwise
from typing import Any

from ...infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)

_logger = get_module_logger(__name__)

_DEFAULT_WINDOW_SECONDS = 300
_DEFAULT_THRESHOLD = 200
_MAX_TRACKED_KEYS = 4096
_RECENT_SUSPECTS_CAP = 256

_DEFAULT_INTERVAL_ENABLED = True
_DEFAULT_INTERVAL_MIN_SAMPLES = 8
_DEFAULT_INTERVAL_CV_THRESHOLD = 0.15
_DEFAULT_INTERVAL_MIN_SECONDS = 2.0
_DEFAULT_INTERVAL_MAX_SECONDS = 3600.0
_DEFAULT_INTERVAL_HISTORY_SAMPLES = 16
_DEFAULT_INTERVAL_HISTORY_MAX_AGE_SECONDS = 86400.0
_DEFAULT_REALERT_SECONDS = 86400.0
_REPORTED_KEY_PREFIX = "c2_beacon:reported"
DEFAULT_EXCLUDE_DOMAINS = (
    "gadnet.lan ntp.org time.apple.com time.windows.com ntp.ubuntu.com "
    "gstatic.com msftconnecttest.com msftncsi.com captive.apple.com "
    "push.apple.com mtalk.google.com connectivity-check.ubuntu.com "
    "nmcheck.gnome.org network-test.debian.org detectportal.firefox.com "
    "windowsupdate.com"
)

_MULTI_LABEL_SUFFIXES = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "me.uk",
        "ltd.uk",
        "plc.uk",
        "com.pl",
        "net.pl",
        "org.pl",
        "edu.pl",
        "gov.pl",
        "waw.pl",
        "com.au",
        "net.au",
        "org.au",
        "co.nz",
        "co.jp",
        "ne.jp",
        "or.jp",
        "co.kr",
        "com.br",
        "com.cn",
        "com.tw",
        "com.hk",
        "com.sg",
        "co.in",
        "com.mx",
        "com.ar",
        "com.tr",
        "co.za",
        "com.ua",
        "co.il",
        "eu.org",
    }
)

_TLDEXTRACT: Any = None
_TLDEXTRACT_PROBED = False


def _resolve_registered_domain(domain: str) -> str:
    global _TLDEXTRACT, _TLDEXTRACT_PROBED
    if not _TLDEXTRACT_PROBED:
        _TLDEXTRACT_PROBED = True
        try:
            import tldextract as _tldextract_mod

            if hasattr(_tldextract_mod, "TLDExtract"):
                _TLDEXTRACT = _tldextract_mod.TLDExtract(
                    cache_dir=None, suffix_list_urls=()
                )
            else:
                _TLDEXTRACT = _tldextract_mod
            _logger.info("c2_beacon_detector: tldextract available")
        except ImportError:
            _TLDEXTRACT = None
            _logger.warning(
                "c2_beacon_detector: tldextract not installed; "
                "registered-domain extraction will use naive heuristic. "
                "Install tldextract for accurate detection."
            )

    domain = (domain or "").strip().lower().rstrip(".")
    if not domain or "." not in domain:
        return ""

    if _TLDEXTRACT is not None:
        try:
            extract = _TLDEXTRACT.extract(domain)
            if extract.registered_domain:
                return extract.registered_domain
        except Exception as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )

    parts = domain.split(".")
    if len(parts) < 2:
        return ""
    if len(parts) >= 3 and ".".join(parts[-2:]) in _MULTI_LABEL_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def parse_exclude_domains(raw: str | list[str] | tuple[str, ...] | None) -> set[str]:
    if raw is None:
        return set()
    if isinstance(raw, (list, tuple)):
        items = [str(d) for d in raw]
    else:
        items = str(raw).replace(",", " ").split()
    return {d.strip().lower().strip(".") for d in items if d.strip(" .")}


class _KeyState:

    __slots__ = ("subdomains", "times")

    def __init__(self, history_samples: int) -> None:
        self.subdomains: deque[tuple[float, str]] = deque()
        self.times: deque[float] = deque(maxlen=history_samples)


class _C2BeaconDetector:

    def __init__(self) -> None:
        self._observations: OrderedDict[tuple[str, str], _KeyState] = OrderedDict()
        self._reported: OrderedDict[tuple[str, str, str], float] = OrderedDict()
        self._suspects_recent: deque[dict[str, Any]] = deque(
            maxlen=_RECENT_SUSPECTS_CAP
        )
        self._stats = {
            "queries_processed": 0,
            "suspects_emitted": 0,
            "suspects_suppressed": 0,
            "excluded_queries": 0,
            "tracked_keys": 0,
            "last_reset_unix": time.time(),
        }
        self._enabled = False
        self._window_seconds = _DEFAULT_WINDOW_SECONDS
        self._threshold = _DEFAULT_THRESHOLD
        self._interval_enabled = _DEFAULT_INTERVAL_ENABLED
        self._interval_min_samples = _DEFAULT_INTERVAL_MIN_SAMPLES
        self._interval_cv_threshold = _DEFAULT_INTERVAL_CV_THRESHOLD
        self._interval_min_seconds = _DEFAULT_INTERVAL_MIN_SECONDS
        self._interval_max_seconds = _DEFAULT_INTERVAL_MAX_SECONDS
        self._history_samples = _DEFAULT_INTERVAL_HISTORY_SAMPLES
        self._history_max_age = _DEFAULT_INTERVAL_HISTORY_MAX_AGE_SECONDS
        self._realert_seconds = _DEFAULT_REALERT_SECONDS
        self._exclude: set[str] = parse_exclude_domains(DEFAULT_EXCLUDE_DOMAINS)

    def configure(
        self,
        enabled: bool,
        window_seconds: int | None = None,
        threshold: int | None = None,
        *,
        interval_enabled: bool | None = None,
        interval_min_samples: int | None = None,
        interval_cv_threshold: float | None = None,
        interval_min_seconds: float | None = None,
        interval_max_seconds: float | None = None,
        interval_history_samples: int | None = None,
        interval_history_max_age_seconds: float | None = None,
        realert_seconds: float | None = None,
        exclude_domains: str | list[str] | None = None,
    ) -> None:
        self._enabled = bool(enabled)
        if window_seconds is not None and window_seconds > 0:
            self._window_seconds = window_seconds
        if threshold is not None and threshold > 0:
            self._threshold = threshold
        if interval_enabled is not None:
            self._interval_enabled = bool(interval_enabled)
        if interval_min_samples is not None and interval_min_samples >= 2:
            self._interval_min_samples = int(interval_min_samples)
        if interval_cv_threshold is not None and interval_cv_threshold >= 0:
            self._interval_cv_threshold = float(interval_cv_threshold)
        if interval_min_seconds is not None and interval_min_seconds > 0:
            self._interval_min_seconds = float(interval_min_seconds)
        if interval_max_seconds is not None and interval_max_seconds > 0:
            self._interval_max_seconds = float(interval_max_seconds)
        if interval_history_samples is not None and interval_history_samples >= 2:
            self._history_samples = int(interval_history_samples)
        if (
            interval_history_max_age_seconds is not None
            and interval_history_max_age_seconds > 0
        ):
            self._history_max_age = float(interval_history_max_age_seconds)
        if realert_seconds is not None and realert_seconds >= 0:
            self._realert_seconds = float(realert_seconds)
        if exclude_domains is not None:
            self._exclude = parse_exclude_domains(exclude_domains)
        self._history_samples = max(self._history_samples, self._interval_min_samples)
        for state in self._observations.values():
            if state.times.maxlen != self._history_samples:
                state.times = deque(state.times, maxlen=self._history_samples)

    def is_enabled(self) -> bool:
        return self._enabled

    def _is_excluded(self, domain: str, registered: str) -> bool:
        try:
            from ...core.config import legacy_router_hostname, router_hostname

            own_hosts = {
                router_hostname().lower(),
                legacy_router_hostname().lower(),
            } - {""}
            if registered in own_hosts or domain in own_hosts:
                return True
            if any(domain.endswith("." + h) for h in own_hosts):
                return True
        except Exception:
            pass
        if not self._exclude:
            return False
        if registered in self._exclude or domain in self._exclude:
            return True
        return any(domain.endswith("." + d) for d in self._exclude)

    def _interval_verdict(self, times: Iterable[float]) -> dict[str, float] | None:
        ts = list(times)
        if len(ts) < self._interval_min_samples:
            return None
        deltas = [t2 - t1 for t1, t2 in pairwise(ts) if t2 > t1]
        if len(deltas) < self._interval_min_samples - 1:
            return None
        mean = statistics.fmean(deltas)
        if mean <= 0 or mean < self._interval_min_seconds:
            return None
        if mean > self._interval_max_seconds:
            return None
        cv = statistics.pstdev(deltas) / mean
        if cv < self._interval_cv_threshold:
            return {"mean": round(mean, 3), "cv": round(cv, 4), "samples": len(ts)}
        return None

    def _state_for(self, key: tuple[str, str]) -> _KeyState:
        state = self._observations.get(key)
        if state is None:
            state = _KeyState(self._history_samples)
            self._observations[key] = state
            while len(self._observations) > _MAX_TRACKED_KEYS:
                self._observations.popitem(last=False)
        else:
            self._observations.move_to_end(key)
        return state

    def _suppressed(self, key: tuple[str, str], kind: str, now: float) -> bool:
        rkey = (key[0], key[1], kind)
        last = self._reported.get(rkey)
        if last is not None and now - last < self._realert_seconds:
            return True
        self._reported[rkey] = now
        self._reported.move_to_end(rkey)
        while len(self._reported) > _MAX_TRACKED_KEYS:
            self._reported.popitem(last=False)
        return False

    async def observe(self, source_ip: str, domain: str) -> None:
        if not self._enabled:
            return
        try:
            self._stats["queries_processed"] += 1
            domain = (domain or "").strip().lower().rstrip(".")
            registered = _resolve_registered_domain(domain)
            if not registered:
                return
            if self._is_excluded(domain, registered):
                self._stats["excluded_queries"] += 1
                return

            key = (source_ip or "unknown", registered)
            now = time.time()
            state = self._state_for(key)
            self._stats["tracked_keys"] = len(self._observations)

            if domain != registered:
                buf = state.subdomains
                buf.append((now, domain))
                window_start = now - self._window_seconds
                while buf and buf[0][0] < window_start:
                    buf.popleft()
                unique_subdomains = len({d for _, d in buf})
                if unique_subdomains >= self._threshold:
                    buf.clear()
                    event = {
                        "source_ip": key[0],
                        "registered_domain": key[1],
                        "kind": "count",
                        "unique_subdomains": unique_subdomains,
                        "window_seconds": self._window_seconds,
                        "detected_unix": now,
                    }
                    await self._report(
                        key,
                        event,
                        now,
                        event_type="dns_c2_beacon_suspected",
                        technique_id="T1071.004",
                    )
                    return

            if not self._interval_enabled:
                return

            times = state.times
            horizon = now - self._history_max_age
            while times and times[0] < horizon:
                times.popleft()
            if times and now - times[-1] < self._interval_min_seconds:
                return
            times.append(now)
            if len(times) < self._interval_min_samples:
                return
            verdict = self._interval_verdict(times)
            if verdict is None:
                return
            times.clear()
            event = {
                "source_ip": key[0],
                "registered_domain": key[1],
                "kind": "interval",
                "mean_interval_s": verdict["mean"],
                "cv": verdict["cv"],
                "samples": verdict["samples"],
                "window_seconds": int(self._history_max_age),
                "detected_unix": now,
            }
            await self._report(
                key,
                event,
                now,
                event_type="dns_c2_beacon_interval_suspected",
                technique_id=["T1071", "T1029"],
            )
        except Exception as e:
            _logger.debug(f"c2_beacon_detector observe error: {e}")

    async def _report(
        self,
        key: tuple[str, str],
        event: dict[str, Any],
        now: float,
        *,
        event_type: str,
        technique_id: str | list[str],
    ) -> None:
        kind = str(event["kind"])
        if self._suppressed(key, kind, now) or not await self._claim_report(
            key, kind, now
        ):
            self._stats["suspects_suppressed"] += 1
            return
        self._suspects_recent.appendleft(event)
        self._stats["suspects_emitted"] += 1
        await self._emit_audit(event, event_type=event_type, technique_id=technique_id)

    async def _claim_report(self, key: tuple[str, str], kind: str, now: float) -> bool:
        expire = int(self._realert_seconds)
        if expire <= 0:
            return True
        try:
            from ...core.database import db

            claimed = await db.set_nx(
                f"{_REPORTED_KEY_PREFIX}:{key[0]}:{key[1]}:{kind}", now, expire=expire
            )
        except Exception as exc:
            _logger.debug(f"c2_beacon_detector realert claim failed: {exc}")
            return True
        return claimed is not False

    async def _emit_audit(
        self,
        event: dict[str, Any],
        *,
        event_type: str,
        technique_id: str | list[str],
        tactic: str = "command-and-control",
    ) -> None:
        try:
            from ...infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type=event_type,
                username=None,
                details={
                    **event,
                    "technique_id": technique_id,
                    "tactic": tactic,
                },
                severity="high",
            )
        except Exception as audit_err:
            _logger.debug(f"c2_beacon_detector audit emit failed: {audit_err}")

        from ...infrastructure.notifications.dispatch import notify_admin_alert

        source_ip = event.get("source_ip")
        domain = event.get("registered_domain")
        how = (
            "at a regular rhythm"
            if event.get("kind") == "interval"
            else "through many random subdomains"
        )
        await notify_admin_alert(
            "dns_c2_beacon",
            event_key=f"{source_ip}:{domain}",
            title="Possible malware calling home",
            body=f"{source_ip} keeps looking up {domain} {how}.",
            severity="high",
            cooldown_seconds=3600,
            url="/admin/devices",
        )

    def list_recent(self, limit: int = 50) -> list[dict[str, Any]]:
        return list(self._suspects_recent)[: max(1, limit)]

    def get_stats(self) -> dict[str, Any]:
        return dict(self._stats)


c2_beacon_detector = _C2BeaconDetector()


__all__ = [
    "DEFAULT_EXCLUDE_DOMAINS",
    "c2_beacon_detector",
    "parse_exclude_domains",
    "_resolve_registered_domain",
]
