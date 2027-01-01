from .dispatcher import ExecutionResult
from .status_sources import optional_read

_SCOPES = {
    "router_wide": ("cała sieć", "router-wide"),
    "zone": ("strefa", "zone"),
    "device": ("urządzenie", "device"),
    "account": ("konto", "account"),
    "role": ("rola domowa", "household role"),
}


async def safe_search_snapshot(
    language: str,
    *,
    request=None,
    device_key: str | None = None,
) -> ExecutionResult:
    from ...network.dns_filter.safe_search_lookup import safe_search_for_client
    from ...network.utilities import get_client_ip

    en = language == "en"
    operation = "get_client_safe_search"
    data = await optional_read(
        safe_search_for_client(
            client_ip=get_client_ip(request) if request is not None else None,
            device_key=device_key,
        ),
        timeout=2.5,
    )
    if data is None:
        message = (
            "The DNS client address or SafeSearch configuration could not be confirmed."
            if en
            else "Nie udało się potwierdzić adresu klienta DNS lub konfiguracji SafeSearch."
        )
        return ExecutionResult(
            action=operation, success=False, message=message, speech_text=message
        )
    if data["enabled"]:
        scopes = ", ".join(_SCOPES[scope][en] for scope in data["scopes"])
        mode = data["youtube_mode"]
        youtube = mode if en else {"moderate": "umiarkowany", "strict": "ścisły"}[mode]
        message = (
            f"SafeSearch is configured for this client through {scopes}. YouTube restriction mode: {youtube}."
            if en
            else f"SafeSearch jest skonfigurowany dla tego klienta. Zakresy: {scopes}. Tryb ograniczeń YouTube: {youtube}."
        )
    else:
        message = (
            "The configured SafeSearch scopes did not match this DNS client."
            if en
            else "Żaden zapisany zakres SafeSearch nie obejmuje tego klienta DNS."
        )
    return ExecutionResult(
        action=operation,
        success=True,
        message=message,
        speech_text=message,
        details={"basis": "configured_safe_search", **data},
    )


async def named_safe_search_snapshot(name: str, device_key: str, language: str) -> dict:
    state = await safe_search_snapshot(language, device_key=device_key)
    return {
        "success": state.success,
        "message": f"{name}. {state.message}",
        "data": state.details,
    }
