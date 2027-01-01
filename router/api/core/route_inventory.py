from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class RouteEntry:

    path: str
    route: Any
    methods: frozenset[str]
    endpoint: Callable[..., Any] | None
    name: str | None


def _entry(route: Any, path: str) -> RouteEntry:
    return RouteEntry(
        path=path,
        route=route,
        methods=frozenset(getattr(route, "methods", None) or ()),
        endpoint=getattr(route, "endpoint", None),
        name=getattr(route, "name", None),
    )


def iter_routes(container: Any) -> Iterator[RouteEntry]:
    routes: Iterable[Any] = getattr(container, "routes", container)

    def walk(route: Any, context: Any) -> Iterator[RouteEntry]:
        inner = getattr(route, "original_router", None)
        if inner is not None:
            child = route.include_context
            if context is not None:
                child = context.combine(child)
            for sub in inner.routes:
                yield from walk(sub, child)
            return
        path = getattr(route, "path", None)
        if path is None:
            return
        yield _entry(route, context.path_for(route) if context is not None else path)

    for route in routes:
        yield from walk(route, None)


def route_paths(container: Any) -> set[str]:
    return {entry.path for entry in iter_routes(container)}


def endpoint_for(app: Any, method: str, path: str) -> Callable[..., Any] | None:
    from starlette.routing import compile_path

    for entry in iter_routes(app):
        if entry.endpoint is None or (entry.methods and method not in entry.methods):
            continue
        if compile_path(entry.path)[0].match(path):
            return entry.endpoint
    return None
