from .dispatcher import ExecutionResult
from .status_sources import optional_read


async def dns_catalog_snapshot(operation: str, language: str) -> ExecutionResult:
    from ...network.dns_filter.category_manager import category_manager

    en = language == "en"
    categories = operation == "get_dns_category_statistics"
    details: dict = {}
    if categories:
        category_stats = await optional_read(
            category_manager.get_category_statistics(primary_only=True), timeout=1.5
        )
        if category_stats is not None:
            with_sources = sum(
                row.source_count > 0 for row in category_stats.categories
            )
            enabled = sum(row.enabled_sources for row in category_stats.categories)
            catalog_size = len(category_stats.categories)
            sources = category_stats.total_sources
            domains = category_stats.total_domains
            details = {
                "categories_in_catalog": catalog_size,
                "categories_with_sources": with_sources,
                "sources": sources,
                "enabled_sources": enabled,
                "last_recorded_domain_entries": domains,
            }
            message = (
                f"DNS categories in the catalog — {catalog_size}, with configured sources — {with_sources}. "
                f"Enabled sources — {enabled} of {sources}. Their last recorded domain entry counts add up to {domains}. "
                "The same domain can appear in more than one source."
                if en
                else f"Kategorie DNS w katalogu — {catalog_size}, ze skonfigurowanymi źródłami — {with_sources}. "
                f"Włączone źródła — {enabled} z {sources}. Suma zapisanych liczników wpisów domenowych wynosi {domains}. "
                "Ta sama domena może występować w kilku źródłach."
            )
        else:
            message = (
                "DNS category statistics are currently unavailable."
                if en
                else "Statystyki kategorii DNS są teraz niedostępne."
            )
    else:
        policy_stats = await optional_read(
            category_manager.get_policy_statistics(primary_only=True), timeout=1.5
        )
        if policy_stats is not None:
            details = policy_stats.model_dump()
            message = (
                f"Saved DNS policy definitions — {policy_stats.total_policies}, including {policy_stats.template_policies} templates. "
                f"Saved assignments — {policy_stats.zone_assignments} zone, {policy_stats.device_assignments} device, "
                f"{policy_stats.user_assignments} account, {policy_stats.role_assignments} household role and "
                f"{policy_stats.global_assignments} global. Counts include disabled records."
                if en
                else f"Zapisane definicje polityk DNS — {policy_stats.total_policies}, w tym {policy_stats.template_policies} szablonów. "
                f"Zapisane przypisania — do stref {policy_stats.zone_assignments}, do urządzeń {policy_stats.device_assignments}, "
                f"do kont {policy_stats.user_assignments}, do ról domowych {policy_stats.role_assignments}, "
                f"globalne {policy_stats.global_assignments}. Liczby obejmują rekordy wyłączone."
            )
        else:
            message = (
                "DNS policy statistics are currently unavailable."
                if en
                else "Statystyki polityk DNS są teraz niedostępne."
            )
    return ExecutionResult(
        action=operation,
        success=bool(details),
        message=message,
        speech_text=message,
        details=details,
    )
