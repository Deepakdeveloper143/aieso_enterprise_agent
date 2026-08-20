from __future__ import annotations

import asyncio
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Coroutine, Optional

logger = logging.getLogger(__name__)


class EventPriority(int, Enum):
    CRITICAL = 0
    HIGH = 1
    NORMAL = 2
    LOW = 3


@dataclass
class Event:
    topic: str
    payload: dict[str, Any]
    source: str  # agent_type or "system"
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    priority: EventPriority = EventPriority.NORMAL
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    correlation_id: Optional[str] = None

    def __repr__(self) -> str:
        return f"<Event topic={self.topic!r} source={self.source!r} id={self.event_id}>"


EventHandler = Callable[[Event], Coroutine[Any, Any, None]]


class EventBus:
    """
    Async pub/sub event bus for inter-agent communication.

    Topics follow the pattern: <domain>.<entity>.<action>
    Examples:
      - finding.critical.detected
      - workflow.stage.transitioned
      - agent.security.heartbeat
      - approval.request.created
      - scan.completed
    """

    def __init__(self) -> None:
        self._subscribers: dict[str, list[EventHandler]] = {}
        self._wildcard_subscribers: list[tuple[str, EventHandler]] = []
        self._dead_letter_queue: asyncio.Queue[Event] = asyncio.Queue(maxsize=1000)
        self._lock = asyncio.Lock()
        self._published_count = 0
        self._failed_count = 0

    async def subscribe(self, topic: str, handler: EventHandler) -> None:
        """Subscribe to a topic. Use '*' as a wildcard prefix (e.g. 'finding.*')."""
        async with self._lock:
            if topic.endswith(".*") or topic == "*":
                self._wildcard_subscribers.append((topic.rstrip(".*"), handler))
                logger.debug("Wildcard subscription registered: %s", topic)
            else:
                self._subscribers.setdefault(topic, []).append(handler)
                logger.debug("Subscription registered: %s", topic)

    async def unsubscribe(self, topic: str, handler: EventHandler) -> None:
        async with self._lock:
            if topic in self._subscribers:
                try:
                    self._subscribers[topic].remove(handler)
                except ValueError:
                    pass

    async def publish(self, event: Event) -> None:
        """Publish an event. Handlers are invoked concurrently."""
        self._published_count += 1
        handlers: list[EventHandler] = []

        async with self._lock:
            direct = self._subscribers.get(event.topic, [])
            handlers.extend(direct)
            for prefix, handler in self._wildcard_subscribers:
                if not prefix or event.topic.startswith(prefix):
                    handlers.append(handler)

        if not handlers:
            logger.debug("No subscribers for topic %s", event.topic)
            return

        tasks = [asyncio.create_task(self._safe_invoke(handler, event)) for handler in handlers]
        await asyncio.gather(*tasks, return_exceptions=True)

    async def _safe_invoke(self, handler: EventHandler, event: Event) -> None:
        try:
            await handler(event)
        except Exception as exc:
            self._failed_count += 1
            logger.error(
                "Event handler failed for topic %s: %s", event.topic, exc, exc_info=True
            )
            try:
                self._dead_letter_queue.put_nowait(event)
            except asyncio.QueueFull:
                logger.warning("Dead letter queue full — dropping failed event %s", event.event_id)

    async def drain_dead_letters(self) -> list[Event]:
        """Return and clear the dead letter queue."""
        dead_letters: list[Event] = []
        while not self._dead_letter_queue.empty():
            try:
                dead_letters.append(self._dead_letter_queue.get_nowait())
            except asyncio.QueueEmpty:
                break
        return dead_letters

    @property
    def stats(self) -> dict[str, int]:
        return {
            "published": self._published_count,
            "failed": self._failed_count,
            "dead_letters": self._dead_letter_queue.qsize(),
            "topics": len(self._subscribers),
        }


# Module-level singleton — shared across the entire process
_bus: Optional[EventBus] = None


def get_event_bus() -> EventBus:
    global _bus
    if _bus is None:
        _bus = EventBus()
    return _bus
