from datetime import UTC, datetime, timedelta

from ...core.config import get_config
from ...core.database_keys import DatabaseKeys

INTERNET_REPLY_FIELD = "internet_reply_at"
RECENT_REPLY_SECONDS = 300


async def recent_device_internet_reply(mac: str) -> datetime | None:
    from .aggregator import traffic_destinations_aggregator

    try:
        identifier = DatabaseKeys.normalize_mac_for_key(mac)
    except ValueError:
        return None
    settings = get_config().monitoring
    if settings.TRAFFIC_ACCT_MODE != "per-device":
        return None
    revision = settings.traffic_acct_mode_revision
    epoch = settings.traffic_acct_mode_epoch
    client = await traffic_destinations_aggregator._client()
    if client is None:
        return None
    now = datetime.now(UTC)
    cutoff = now - timedelta(seconds=RECENT_REPLY_SECONDS)
    interval = max(60, settings.TRAFFIC_ACCT_BUCKET_SECONDS)
    first = int(cutoff.timestamp()) // interval
    last = int(now.timestamp()) // interval
    pipe = client.pipeline(transaction=False)
    for bucket in range(first, last + 1):
        pipe.hget(
            DatabaseKeys.traffic_series_key(identifier, bucket), INTERNET_REPLY_FIELD
        )
    rows = await pipe.execute()
    if get_config().monitoring.traffic_acct_mode_revision != revision:
        return None
    latest = None
    for value in rows:
        if isinstance(value, bytes):
            value = value.decode("ascii", errors="replace")
        if not isinstance(value, str):
            continue
        recorded_epoch, separator, raw_timestamp = value.rpartition("|")
        if not separator or recorded_epoch != epoch:
            continue
        try:
            stamp = datetime.fromisoformat(raw_timestamp)
        except ValueError:
            continue
        if stamp.tzinfo is not None and cutoff <= stamp <= now:
            latest = stamp if latest is None else max(stamp, latest)
    return latest
