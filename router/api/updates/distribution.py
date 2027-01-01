import json
import re
from pathlib import Path
from urllib.parse import urlsplit


def headers_for(url: str, marker: Path) -> dict[str, str]:
    endpoint = urlsplit(url)
    if endpoint.scheme != "https" or endpoint.netloc.lower() not in {
        "updates.gadnet.pl",
        "updates.gadnet.pl:443",
    }:
        return {}
    try:
        with marker.open("rb") as stream:
            raw = stream.read(513)
        if len(raw) != 512:
            return {}
        value = json.loads(raw)
        credential = value["distribution_id"] + "." + value["mac"]
        if re.fullmatch(r"[a-f0-9]{32}\.[a-f0-9]{64}", credential):
            return {"X-Gadnet-Distribution": credential}
    except (OSError, ValueError, TypeError, KeyError):
        pass
    return {}
