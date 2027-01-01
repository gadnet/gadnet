from ...network.dns_filter.parsers import normalize_domain
from .dispatcher import ExecutionResult
from .status_sources import optional_read


async def dns_preview(
    language: str,
    target: str | None,
    *,
    request=None,
    device_key: str | None = None,
) -> ExecutionResult:
    from ...network.dns_filter.domain_lookup import preview_domain_for_client
    from ...network.utilities import get_client_ip
    from .device_dns import _RPZ_SOURCES, _rpz_source

    en = language == "en"
    domain = normalize_domain(target) if target and "*" not in target else None
    data: dict = {"basis": "configured_dns_policy"}
    if domain is None:
        message = "Specify one domain name." if en else "Podaj jedną nazwę domeny."
    else:
        data["domain"] = domain
        verdict = await optional_read(
            preview_domain_for_client(
                domain,
                client_ip=get_client_ip(request) if request is not None else None,
                device_key=device_key,
            ),
            timeout=2.5,
        )
        if verdict is None:
            message = (
                "The DNS configuration or client address could not be confirmed."
                if en
                else "Nie udało się potwierdzić konfiguracji DNS lub adresu klienta."
            )
        else:
            if verdict.blocked:
                action = "block"
                statement = (
                    f"the configured DNS policy would block {domain}."
                    if en
                    else f"skonfigurowana polityka DNS zablokowałaby {domain}."
                )
            elif verdict.whitelisted:
                action = "allow_list"
                statement = (
                    f"{domain} matches a DNS allow rule."
                    if en
                    else f"{domain} pasuje do reguły zezwalającej DNS."
                )
            else:
                action = "no_matching_rule"
                statement = (
                    f"no matching rule for {domain} was found in the evaluated DNS lists."
                    if en
                    else f"w sprawdzonych listach DNS nie ma pasującej reguły dla {domain}."
                )
            data["action"] = action
            message = (
                "DNS configuration preview: " if en else "Podgląd konfiguracji DNS: "
            ) + statement
            scope, _, name = (verdict.source or "").partition(":")
            if scope == "category":
                source, description = _rpz_source(f"gadnet-{name}", language)
                data.update(source)
                if description:
                    message += " " + description
            else:
                scope = {
                    "source": "subscribed_list",
                    "source_allow": "subscribed_list",
                }.get(scope, scope)
                if scope == "zone" and name == "everyone":
                    scope = "everyone"
                if scope in _RPZ_SOURCES:
                    data["policy_source"] = scope
                    label = _RPZ_SOURCES[scope][en]
                    message += f" Source: {label}." if en else f" Źródło: {label}."
            matched = normalize_domain(verdict.matched_entry or "", allow_tld=True)
            if matched and (domain == matched or domain.endswith(f".{matched}")):
                data["matched_entry"] = matched
                message += (
                    f" Matched domain: {matched}."
                    if en
                    else f" Pasujący wpis: {matched}."
                )
            if scope == "subscribed_list" and verdict.matched_source_name:
                name = "".join(
                    character
                    for character in verdict.matched_source_name[:96]
                    if character.isprintable()
                ).strip()
                if name:
                    data["matched_list"] = name
                    message += (
                        f" Subscribed list: {name}."
                        if en
                        else f" Subskrybowana lista: {name}."
                    )
            message += (
                " Conditional rules and SafeSearch require a separate check."
                if en
                else " Reguły warunkowe i SafeSearch wymagają osobnego sprawdzenia."
            )
    return ExecutionResult(
        action="get_client_dns_preview",
        success="action" in data,
        message=message,
        speech_text=message,
        details=data,
    )


async def named_dns_preview(
    name: str, device_key: str, target: str | None, language: str
) -> dict:
    preview = await dns_preview(language, target, device_key=device_key)
    return {
        "success": preview.success,
        "message": f"{name}. {preview.message}",
        "data": preview.details,
    }
