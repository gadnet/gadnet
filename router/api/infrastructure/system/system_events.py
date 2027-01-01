#!/usr/bin/env python3

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from ..logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)
logger = get_module_logger(__name__)


class EventPriority(Enum):

    CRITICAL = 1
    HIGH = 2
    NORMAL = 3
    LOW = 4


@dataclass
class SystemEvent:

    event_type: str
    data: dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))
    priority: EventPriority = EventPriority.NORMAL
    source: str | None = None
    correlation_id: str | None = None


@dataclass
class EventSubscription:

    event_type: str
    handler: Callable
    condition: Callable[[SystemEvent], bool] | None = None
    one_time: bool = False
    subscription_id: str | None = None


class SystemEventBus:

    def __init__(self, max_history: int = 100):
        self._subscribers: dict[str, list[EventSubscription]] = {}
        self._event_queue: asyncio.Queue = asyncio.Queue()
        self._event_history: list[SystemEvent] = []
        self._max_history = max_history
        self._running = False
        self._processor_task: asyncio.Task | None = None
        self._lock: asyncio.Lock | None = None
        self._waiting_futures: dict[str, list[asyncio.Future]] = {}

    def _get_lock(self) -> asyncio.Lock:
        try:
            current_loop = asyncio.get_running_loop()

            if self._lock is not None:
                lock_loop = getattr(self._lock, "_loop", None)
                if (
                    lock_loop is None
                    or lock_loop != current_loop
                    or lock_loop.is_closed()
                ):
                    self._lock = asyncio.Lock()
            else:
                self._lock = asyncio.Lock()
        except RuntimeError:
            self._lock = asyncio.Lock()

        return self._lock

    async def start(self):
        if self._running:
            return

        self._running = True
        self._processor_task = asyncio.create_task(self._process_events())
        logger.info("SystemEventBus started")

    async def stop(self):
        if not self._running:
            return

        self._running = False
        if self._processor_task:
            self._processor_task.cancel()
            try:
                await self._processor_task
            except asyncio.CancelledError as _silent_err:
                _audit_silent_logger.debug(
                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                )

        async with self._get_lock():
            for futures in self._waiting_futures.values():
                for future in futures:
                    if not future.done():
                        future.cancel()
            self._waiting_futures.clear()

        logger.info("SystemEventBus stopped")

    async def emit(
        self,
        event_type: str,
        data: dict[str, Any] | None = None,
        priority: EventPriority = EventPriority.NORMAL,
        source: str | None = None,
    ) -> None:
        event = SystemEvent(
            event_type=event_type, data=data or {}, priority=priority, source=source
        )

        await self._event_queue.put(event)
        logger.debug(f"Event emitted: {event_type} from {source} with data: {data}")

    async def subscribe(
        self,
        event_type: str,
        handler: Callable,
        condition: Callable[[SystemEvent], bool] | None = None,
        one_time: bool = False,
    ) -> str:
        import uuid

        subscription_id = str(uuid.uuid4())

        subscription = EventSubscription(
            event_type=event_type,
            handler=handler,
            condition=condition,
            one_time=one_time,
            subscription_id=subscription_id,
        )

        async with self._get_lock():
            if event_type not in self._subscribers:
                self._subscribers[event_type] = []
            self._subscribers[event_type].append(subscription)

        logger.debug(f"Subscribed to {event_type} (ID: {subscription_id})")
        return subscription_id

    async def unsubscribe(self, subscription_id: str) -> bool:
        async with self._get_lock():
            for event_type, subscriptions in self._subscribers.items():
                for i, sub in enumerate(subscriptions):
                    if sub.subscription_id == subscription_id:
                        del subscriptions[i]
                        logger.debug(
                            f"Unsubscribed ID: {subscription_id} from {event_type}"
                        )
                        return True
        return False

    async def wait_for(
        self,
        event_type: str,
        condition: Callable[[SystemEvent], bool] | None = None,
        timeout: float = 30.0,
    ) -> SystemEvent | None:
        future = asyncio.Future()

        async with self._get_lock():
            if event_type not in self._waiting_futures:
                self._waiting_futures[event_type] = []
            self._waiting_futures[event_type].append(future)

        async def event_handler(event: SystemEvent):
            if condition is None or condition(event):
                if not future.done():
                    future.set_result(event)

        subscription_id = await self.subscribe(
            event_type=event_type,
            handler=event_handler,
            condition=condition,
            one_time=True,
        )

        try:
            event = await asyncio.wait_for(future, timeout=timeout)
            logger.debug(f"Received waited event: {event_type}")
            return event
        except TimeoutError:
            logger.warning(
                f"Timeout waiting for event: {event_type} (timeout: {timeout}s)"
            )
            await self.unsubscribe(subscription_id)
            return None
        finally:
            async with self._get_lock():
                if event_type in self._waiting_futures:
                    if future in self._waiting_futures[event_type]:
                        self._waiting_futures[event_type].remove(future)

    async def _process_events(self):
        logger.debug("Event processor started")

        while self._running:
            try:
                event = await asyncio.wait_for(self._event_queue.get(), timeout=1.0)

                self._event_history.append(event)
                if len(self._event_history) > self._max_history:
                    self._event_history.pop(0)

                await self._dispatch_event(event)

            except TimeoutError:
                continue
            except Exception as e:
                logger.error(f"Error processing event: {e}")

    async def _dispatch_event(self, event: SystemEvent):
        async with self._get_lock():
            exact_subs = self._subscribers.get(event.event_type, []).copy()

            wildcard_subs = []
            for pattern, subs in self._subscribers.items():
                if pattern.endswith("*"):
                    prefix = pattern[:-1]
                    if event.event_type.startswith(prefix):
                        wildcard_subs.extend(subs.copy())

        all_subs = exact_subs + wildcard_subs

        tasks = []
        one_time_subs = []

        for sub in all_subs:
            if sub.condition and not sub.condition(event):
                continue

            try:
                task = asyncio.create_task(sub.handler(event))
                tasks.append(task)

                if sub.one_time and sub.subscription_id:
                    one_time_subs.append(sub.subscription_id)

            except Exception as e:
                logger.error(f"Error creating handler task for {event.event_type}: {e}")

        if tasks:
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for result in results:
                if isinstance(result, Exception):
                    logger.error(f"Handler error for {event.event_type}: {result}")

        for sub_id in one_time_subs:
            await self.unsubscribe(sub_id)


_event_bus: SystemEventBus | None = None


def get_event_bus() -> SystemEventBus:
    global _event_bus
    if _event_bus is None:
        _event_bus = SystemEventBus()
    return _event_bus


system_event_bus = get_event_bus()


class Events:

    BRIDGE_CREATED = "bridge.{name}.created"
    BRIDGE_READY = "bridge.{name}.ready"
    BRIDGE_ERROR = "bridge.{name}.error"

    INTERFACE_UP = "interface.{name}.up"
    INTERFACE_DOWN = "interface.{name}.down"
    INTERFACE_READY = "interface.{name}.ready"

    SERVICE_STARTED = "service.{name}.started"
    SERVICE_READY = "service.{name}.ready"
    SERVICE_STOPPED = "service.{name}.stopped"
    SERVICE_ERROR = "service.{name}.error"

    WIFI_DRIVER_LOADED = "wifi.driver.loaded"
    WIFI_INTERFACE_READY = "wifi.interface.ready"
    WIFI_AP_STARTED = "wifi.ap.started"
    WIFI_AP_STOPPED = "wifi.ap.stopped"

    ZONE_CREATED = "zone.{id}.created"
    ZONE_READY = "zone.{id}.ready"
    ZONE_ERROR = "zone.{id}.error"

    SYSTEM_STARTUP = "system.startup"
    SYSTEM_READY = "system.ready"
    SYSTEM_SHUTDOWN = "system.shutdown"


async def emit_from_fifo():
    import os

    import aiofiles

    from ...core.config import _get_system_value

    fifo_path = str(_get_system_value("EVENT_FIFO", "/run/gadnet/events.fifo"))

    if not os.path.exists(fifo_path):
        try:
            os.makedirs(os.path.dirname(fifo_path), exist_ok=True)
            if hasattr(os, "mkfifo"):
                os.mkfifo(fifo_path)  # pylint: disable=no-member
            else:
                logger.warning("FIFO not supported on this platform (Windows)")
                return
        except Exception as e:
            logger.error(f"Failed to create FIFO: {e}")
            return

    event_bus = get_event_bus()

    try:
        async with aiofiles.open(fifo_path) as fifo:
            while True:
                line = await fifo.readline()
                if line:
                    event_type = line.strip()
                    if event_type:
                        await event_bus.emit(event_type, source="shell")
                        logger.debug(f"Emitted event from FIFO: {event_type}")
                else:
                    await asyncio.sleep(0.1)
    except Exception as e:
        logger.error(f"Error reading from FIFO: {e}")
