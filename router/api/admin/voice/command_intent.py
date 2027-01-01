from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from functools import cache

from pydantic import ValidationError

from .assistant_models import (
    MAX_ROUTINE_STEPS,
    STATUS_OPERATIONS,
    RoutineCommand,
    RoutinePlan,
)
from .intent import dual_wan_reads, quick_read_request, update_storage_reads

_POLISH = str.maketrans("ĄĆĘŁŃÓŚŹŻąćęłńóśźż", "ACELNOSZZacelnoszz")
_POLITE_PREFIX = re.compile(
    r"(?:(?:czy\s+)?(?:mo[żz]esz|m[oó]g[łl]by[śs]|m[oó]g[łl]aby[śs])(?:\s+(?:mi|prosz[ęe]))?|prosz[ęe]"
    r"|(?:can|could|would)\s+you(?:\s+please)?|please)(?:\s*,\s*|\s+)",
    re.IGNORECASE,
)
_POLITE_VERBS = {
    "autoryzowac": "autoryzuj",
    "odblokowac": "odblokuj",
    "otworzyc": "otwórz",
    "podac": "podaj",
    "pokazac": "pokaż",
    "przejsc": "przejdź",
    "przeniesc": "przenieś",
    "przypisac": "przypisz",
    "przywrocic": "przywróć",
    "sprawdzic": "sprawdź",
    "ustawic": "ustaw",
    "usunac": "usuń",
    "utworzyc": "utwórz",
    "wlaczyc": "włącz",
    "wstrzymac": "wstrzymaj",
    "wyjasnic": "wyjaśnij",
    "wylaczyc": "wyłącz",
    "wymienic": "wymień",
    "wyswietlic": "wyświetl",
    "zablokowac": "zablokuj",
    "zezwolic": "zezwól",
    "zmienic": "zmień",
    "zrobic": "zrób",
}
_SEPARATORS = re.compile(
    r"[,;?!]|\.(?=\s)|\b(?:i|oraz|albo|potem|nastepnie|and|or|then)\b|\b(?:na|for) \d+",
    re.IGNORECASE,
)
_SCOPES = {
    "device": "urzadzenie|urzadzenia|device",
    "user": "uzytkownika|uzytkownikowi|osobe|osoby|osobie|user|person",
    "zone": "strefe|strefy|strefie|zone",
    "role": "role|roli",
}


def _value(field: str) -> str:
    return rf'(?P<{field}>«[^»]+»|"[^"]+"|[^«»"\r\n]+?)'


_TARGET = _value("target")
_USER = _value("user")
_ZONE = _value("zone")
_POLICY = _value("policy")
_NAME = _value("name")
_SCOPE = "(?P<scope>" + "|".join(_SCOPES.values()) + ")"
_DURATION = (
    r"(?:(?: na| for) (?P<minutes>[1-9][0-9]{0,3}) "
    r"(?P<unit>min|minut|minuty|minute|minutes|h|godzine|godziny|godzin|hour|hours))?"
)


_RULES = (
    (
        "create_user",
        rf"(?:utworz (?:uzytkownika|osobe|konto dla)|create (?:a )?(?:user|person)) {_NAME}",
    ),
    (
        "disable_user",
        rf"(?:wylacz konto(?: uzytkownika)?|disable (?:account(?: for)?|user)) {_TARGET}",
    ),
    (
        "enable_user",
        rf"(?:wlacz konto(?: uzytkownika)?|enable (?:account(?: for)?|user)) {_TARGET}",
    ),
    (
        "assign_owner",
        rf"(?:przypisz urzadzenie|assign device) {_TARGET} (?:do (?:uzytkownika|osoby)|to (?:user|person)) {_USER}",
    ),
    (
        "assign_owner",
        rf"(?:przypisz (?:mu|jej|im) (?:komputer|urzadzenie) {_TARGET}|assign (?:the )?(?:computer|device) {_value('device')} to (?:them|him|her))",
    ),
    (
        "clear_owner",
        rf"(?:usun wlasciciela urzadzenia|clear owner of device|remove owner from device) {_TARGET}",
    ),
    (
        "move_device",
        rf"(?:przenies urzadzenie|move device) {_TARGET} (?:do strefy|to zone) {_ZONE}",
    ),
    (
        "move_device",
        rf"(?:przenies(?: go| je)? do(?: strefy)?|move it to(?: the)?(?: zone)?) {_ZONE}(?: zone)?",
    ),
    (
        "authorize_device",
        rf"(?:autoryzuj urzadzenie|authorize device) {_TARGET} (?:w strefie|in zone) {_ZONE}",
    ),
    (
        "rename_device",
        rf"(?:zmien nazwe urzadzenia|rename device) {_TARGET} (?:na|to) {_NAME}",
    ),
    (
        "block_device",
        rf"(?:zablokuj urzadzenie|block device) {_TARGET}{_DURATION}(?: na stale| permanently)?",
    ),
    (
        "assign_policy",
        rf"(?:przypisz polityke dns|assign dns policy) {_POLICY} (?:do|to) {_SCOPE} {_TARGET}",
    ),
    (
        "remove_policy",
        rf"(?:usun przypisanie polityki dns|remove dns policy assignment) (?:dla|for) {_SCOPE} {_TARGET}",
    ),
    (
        "restore_policy",
        rf"(?:przywroc poprzednia polityke dns|restore previous dns policy) (?:dla|for) {_SCOPE} {_TARGET}",
    ),
    (
        "pause_internet",
        rf"(?:wstrzymaj (?:dostep do )?internetu?|pause internet(?: access)?) (?:dla|for) {_SCOPE} {_TARGET}{_DURATION}",
    ),
    (
        "resume_internet",
        rf"(?:wlacz (?:dostep do )?internetu?|allow internet(?: access)?|resume internet(?: access)?) (?:dla|for) {_SCOPE} {_TARGET}",
    ),
    (
        "restore_internet",
        rf"(?:przywroc poprzedni dostep do internetu|restore previous internet access) (?:dla|for) {_SCOPE} {_TARGET}",
    ),
    (
        "apply_internet_profile",
        rf"(?:ustaw dostep tylko do profilu|allow only internet profile) {_POLICY} (?:dla|for) {_SCOPE} {_TARGET}",
    ),
    (
        "assign_policy",
        rf"{_SCOPE} {_TARGET}: (?:przypisz polityke dns|assign dns policy) {_POLICY}",
    ),
    (
        "pause_internet",
        rf"{_SCOPE} {_TARGET}: (?:wstrzymaj internet|pause internet){_DURATION}",
    ),
)
_COMMANDS = tuple((name, re.compile(rule, re.IGNORECASE)) for name, rule in _RULES)
_CONNECTION_PORT = r"(?:(?:na |on )?(?:porcie |port )?(?P<protocol>tcp|udp) (?:port )?|(?:na porcie |on port |port ))(?P<port>[0-9]{1,5})"
_CONNECTION_SERVICE = rf"(?:{_CONNECTION_PORT}|(?P<all_traffic>caly ruch|wszystkie porty|pelny dostep|ogolny dostep|all traffic|all ports|full access)|(?P<icmp>ping|icmp))"
_CONNECTION_REQUESTS = tuple(
    re.compile(rf"{rule}(?:[, ]+{_CONNECTION_SERVICE})?", re.IGNORECASE)
    for rule in (
        rf"(?:zrob|utworz|ustaw) polaczenie(?:,)? zeby {_TARGET} widzial(?:a|o)? {_value('peer')},? (?:ale |lecz )?nie (?:na odwrot|odwrotnie)",
        rf"(?:zrob|utworz|ustaw) jednokierunkowe polaczenie z {_TARGET} do {_value('peer')}",
        rf"(?:odblokuj|zezwol na|wlacz) komunikacje (?:od|z) {_TARGET} do {_value('peer')}(?:,)? (?:tylko )?(?:w jednym kierunku|jednokierunkowo|bez kierunku odwrotnego)",
        rf"(?:create|set up) (?:a )?one-way connection from {_TARGET} to {_value('peer')}",
        rf"create (?:a )?connection rule z {_TARGET} do {_value('peer')}",
        rf"(?:let|allow) {_TARGET} (?:see|reach|connect to) {_value('peer')},? but not (?:vice versa|the other way around)",
    )
)
_CONNECTION_ACTION = re.compile(
    r"^(?:(?:odblokuj|zezwol na|wlacz) komunikacje|(?:zrob|utworz|ustaw) (?:jednokierunkowe )?polaczenie|create (?:a )?(?:one-way connection|connection rule))\b",
    re.IGNORECASE,
)
_CHILD_PROFILE = re.compile(
    rf"(?:utworzu? profil dziecka|create (?:a )?child profile(?: for)?) {_NAME}",
    re.IGNORECASE,
)
_CHILD_DEVICE_PLAN = re.compile(
    rf"(?:utworzu? profil dziecka {_NAME} i przypisz (?:mu|jej) (?:komputer|urzadzenie) {_TARGET}"
    rf"(?:,)? (?:i |oraz |a nastepnie )?przenies (?:go |je )?do (?:strefy )?{_ZONE}"
    rf"|create (?:a )?child profile (?:for )?{_value('child_name')} and assign (?:the )?"
    rf"(?:computer|device) {_value('device_name')} to (?:them|him|her)"
    rf"(?:,)? (?:and |then |and then )move it to (?:the )?(?:zone )?{_value('zone_name')}(?: zone)?)",
    re.IGNORECASE,
)
_QUOTED_TEXT = r'"[^"\r\n]*"|«[^»\r\n]*»|“[^”\r\n]*”|„[^“”\r\n]*[“”]'
_CLAUSE_BOUNDARIES = re.compile(
    rf"(?P<quoted>{_QUOTED_TEXT})|(?:[,;!?\n]+|\.(?=\s))\s*|"
    r"\b(?:(?:a )?nastepnie|a potem|potem|oraz|i|and then|then|and)\b",
    re.IGNORECASE,
)
_QUOTED = re.compile(_QUOTED_TEXT)
_CLAUSE_PUNCTUATION = re.compile(r"[,;!?\n]|\.(?=\s)")
_EXPLICIT_READ_BOUNDARY = re.compile(
    r"\b(?:i|oraz|potem|nastepnie|and|then)\s+"
    r"(?:pokaz|podaj|wyswietl|wymien|sprawdz|czy|ile|show|list|check|does|how many)\b"
    r"|\b(?:(?<!\bdid )i|oraz|potem|nastepnie|and|then)\s+get\b",
    re.IGNORECASE,
)
_CONDITIONAL_OR_CHOICE = re.compile(
    r"\b(?:jesli|jezeli|gdy|albo|lub|pod warunkiem|if|unless|either|or|provided that)\b",
    re.IGNORECASE,
)


def has_clause_boundary(prompt: str) -> bool:
    text = _QUOTED.sub("", prompt.strip().rstrip(".?!"))
    return bool(_CLAUSE_BOUNDARIES.search(text.translate(_POLISH)))


def _parse_fields(text: str, match: re.Match[str]) -> dict | None:
    fields: dict = {}
    for name, value in match.groupdict().items():
        if value is None or name in {"scope", "minutes", "unit"}:
            continue
        start, end = match.span(name)
        original = text[start:end].strip()
        if original[0:1] in {'"', "«"}:
            original = original[1:-1].strip()
        elif _SEPARATORS.search(value):
            return None
        if not original:
            return None
        fields[name] = original
    if scope := match.groupdict().get("scope"):
        fields["scope"] = next(
            key
            for key, aliases in _SCOPES.items()
            if scope.lower() in aliases.split("|")
        )
    if minutes := match.groupdict().get("minutes"):
        unit = match["unit"].lower()
        fields["minutes"] = int(minutes) * (
            60 if unit == "h" or unit.startswith(("godzin", "hour")) else 1
        )
    return fields


def quick_child_device_plan(prompt: str) -> RoutinePlan | None:
    text = " ".join(prompt.split()).rstrip(".?!")
    match = _CHILD_DEVICE_PLAN.fullmatch(text.translate(_POLISH))
    if match is None or (fields := _parse_fields(text, match)) is None:
        return None
    name = fields.get("name") or fields["child_name"]
    device = fields.get("target") or fields["device_name"]
    zone = fields.get("zone") or fields["zone_name"]
    try:
        return RoutinePlan(
            steps=[
                RoutineCommand(operation="create_user", name=name, child_profile=True),
                RoutineCommand(
                    operation="assign_owner", target=device, user="@last_user"
                ),
                RoutineCommand(operation="move_device", target=device, zone=zone),
            ],
        )
    except ValidationError:
        return None


def quick_change_request(prompt: str) -> RoutineCommand | None:
    text = " ".join(prompt.split()).rstrip(".?!")
    folded = text.translate(_POLISH)
    if connection := _connection_request(text, folded):
        return connection
    if match := _CHILD_PROFILE.fullmatch(folded):
        fields = _parse_fields(text, match)
        if fields is not None:
            try:
                return RoutineCommand(
                    operation="create_user", child_profile=True, **fields
                )
            except ValidationError:
                return None
    for operation, pattern in _COMMANDS:
        if match := pattern.fullmatch(folded):
            fields = _parse_fields(text, match)
            if fields is None:
                continue
            try:
                if "device" in fields:
                    fields["target"] = fields.pop("device")
                return RoutineCommand.model_validate({"operation": operation, **fields})
            except ValidationError:
                return None
    return None


def _connection_request(text: str, folded: str) -> RoutineCommand | None:
    for pattern in _CONNECTION_REQUESTS:
        match = pattern.fullmatch(folded)
        if match is None or (fields := _parse_fields(text, match)) is None:
            continue
        port = fields.get("port")
        if (
            not port
            and not match["peer"].startswith(("«", '"'))
            and re.search(
                r"\b(?:tcp|udp|port|porcie)\s+\d+\b", fields["peer"], re.IGNORECASE
            )
        ):
            return None
        try:
            return RoutineCommand(
                operation="create_one_way_connection",
                target=fields["target"],
                peer=fields["peer"],
                port=int(port) if port and 1 <= int(port) <= 65535 else None,
                protocol=(
                    "icmp"
                    if fields.get("icmp")
                    else fields.get("protocol", "tcp").lower()
                ),
                all_traffic=bool(fields.get("all_traffic")),
            )
        except ValidationError:
            return None
    return None


def connection_service_reply(prompt: str) -> dict | None:
    text = " ".join(prompt.split()).rstrip(".?!").translate(_POLISH)
    match = re.fullmatch(_CONNECTION_SERVICE, text, re.IGNORECASE)
    if match is None:
        return None
    if match["all_traffic"]:
        return {"all_traffic": True}
    if match["icmp"]:
        return {"protocol": "icmp"}
    port = int(match["port"])
    return {
        "port": port if 1 <= port <= 65535 else None,
        "protocol": (match["protocol"] or "tcp").lower(),
    }


def polite_prompt_candidate(text: str) -> str | None:
    text = text.strip()
    if not (prefix := _POLITE_PREFIX.match(text)):
        return None
    reading = text[prefix.end() :]
    parts = reading.split(maxsplit=1)
    if len(parts) == 2 and (
        verb := _POLITE_VERBS.get(parts[0].lower().translate(_POLISH))
    ):
        return f"{verb} {parts[1]}"
    return reading or None


def _clause_spans(text: str, folded: str) -> list[tuple[int, int]]:
    boundaries = [(0, 0)]
    for match in _CLAUSE_BOUNDARIES.finditer(folded):
        if match["quoted"] is not None:
            continue
        if match.start() == boundaries[-1][1] or (
            len(boundaries) > 1 and not text[boundaries[-1][1] : match.start()].strip()
        ):
            boundaries[-1] = (boundaries[-1][0], match.end())
        else:
            boundaries.append(match.span())
    boundaries.append((len(text), len(text)))
    return boundaries


def compound_splits(prompt: str) -> Iterator[tuple[str, str]]:
    text = prompt.strip().rstrip(".?!")
    folded = text.translate(_POLISH)
    if _CONDITIONAL_OR_CHOICE.search(_QUOTED.sub("", folded)):
        return
    for start, end in _clause_spans(text, folded)[1:-1]:
        left, right = text[:start].strip(), text[end:].strip()
        if left and right:
            yield left, right


def quick_plan_request(
    prompt: str,
    requester: str,
    *,
    check_clause: Callable[[str, tuple[RoutineCommand, ...]], bool] | None = None,
) -> RoutineCommand | RoutinePlan | None:
    text = prompt.strip().rstrip(".?!")
    candidate = polite_prompt_candidate(text)
    if candidate is not None and (
        polite := _parse_quick_plan(candidate, requester, check_clause)
    ):
        return polite
    return _parse_quick_plan(text, requester, check_clause)


def _parse_quick_plan(
    text: str,
    requester: str,
    check_clause: Callable[[str, tuple[RoutineCommand, ...]], bool] | None,
) -> RoutineCommand | RoutinePlan | None:
    folded = text.translate(_POLISH)
    plain = _QUOTED.sub("", folded)
    connection_action = _CONNECTION_ACTION.match(plain)
    direct_read = None if connection_action else quick_read_request(text, requester)
    if (
        direct_read is not None
        and direct_read.operation in STATUS_OPERATIONS
        and plain == folded
        and (check_clause is None or check_clause(text, (direct_read,)))
    ):
        return direct_read
    has_condition_or_choice = _CONDITIONAL_OR_CHOICE.search(plain) is not None
    if not has_condition_or_choice:
        if (
            connection := _connection_request(
                " ".join(text.split()), " ".join(folded.split())
            )
        ) and (check_clause is None or check_clause(text, (connection,))):
            return connection
        if (
            direct_read is not None
            and not _CLAUSE_PUNCTUATION.search(plain)
            and not _EXPLICIT_READ_BOUNDARY.search(plain)
            and (check_clause is None or check_clause(text, (direct_read,)))
        ):
            return direct_read
        if (direct_child := quick_child_device_plan(text)) and (
            check_clause is None or check_clause(text, tuple(direct_child.steps))
        ):
            return direct_child

    boundaries = _clause_spans(text, folded)

    @cache
    def collect(
        start: int, list_context: bool = False
    ) -> tuple[RoutineCommand, ...] | None:
        if start == len(boundaries) - 1:
            return ()
        for end in range(len(boundaries) - 1, start, -1):
            part = text[boundaries[start][1] : boundaries[end][0]].strip()
            if not part:
                continue
            folded_part = part.translate(_POLISH)
            plain_part = _QUOTED.sub("", folded_part)
            ambiguous_part = (
                has_condition_or_choice
                and _CONDITIONAL_OR_CHOICE.search(plain_part) is not None
            )
            child = None if ambiguous_part else quick_child_device_plan(part)
            if child is not None:
                steps, next_list = tuple(child.steps), False
            elif (
                not ambiguous_part
                and plain_part == folded_part
                and (
                    grouped_reads := dual_wan_reads(part) or update_storage_reads(part)
                )
            ):
                steps, next_list = grouped_reads, False
            else:
                explicit_boundary = _CLAUSE_PUNCTUATION.search(
                    plain_part
                ) or _EXPLICIT_READ_BOUNDARY.search(plain_part)
                if ambiguous_part:
                    command = quick_read_request(part, requester)
                    if (
                        explicit_boundary
                        or plain_part != folded_part
                        or command is None
                        or command.operation not in STATUS_OPERATIONS
                    ):
                        continue
                elif explicit_boundary:
                    command = _connection_request(part, folded_part)
                else:
                    command = quick_read_request(
                        part, requester
                    ) or quick_change_request(part)
                if command is None and list_context and not explicit_boundary:
                    inherited = quick_read_request(f"Show {part}", requester)
                    if inherited is not None and inherited.operation.startswith(
                        "list_"
                    ):
                        command = inherited
                if command is None:
                    continue
                steps, next_list = (command,), command.operation.startswith("list_")
            if check_clause is not None and not check_clause(part, steps):
                continue
            tail = collect(end, next_list)
            if tail is not None:
                return (*steps, *tail)
        return None

    steps = collect(0)
    if not steps:
        if has_condition_or_choice:
            return RoutinePlan(
                question="Podaj jednoznaczne kroki bez warunków lub alternatyw. / List explicit steps without conditions or alternatives."
            )
        if connection_action:
            return RoutinePlan(
                question="Wskaż urządzenie źródłowe, docelowe i kierunek połączenia. / Specify the source device, destination device and connection direction."
            )
        return None
    if len(steps) == 1:
        return steps[0]
    if len(steps) > MAX_ROUTINE_STEPS:
        return RoutinePlan(
            question=f"Podaj maksymalnie {MAX_ROUTINE_STEPS} kroków w jednej wiadomości. / Use at most {MAX_ROUTINE_STEPS} steps per message."
        )
    try:
        return RoutinePlan(steps=list(steps))
    except ValidationError:
        return RoutinePlan(question="Usuń powtórzone kroki. / Remove duplicate steps.")
