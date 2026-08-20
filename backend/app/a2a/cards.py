from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from app.a2a.capabilities import agent_capabilities, agent_task_types, is_privileged
from app.core.base_agent import BaseAgent
from app.core.supervisor import Supervisor


class AgentCard(BaseModel):
    """
    An agent's advertised identity and capabilities — its A2A "business card".

    Built from the registered agent, so the registry is the one source of truth
    and a card can never disagree with the agent it describes.
    """

    agent_id: str
    name: str
    version: str
    description: str
    capabilities: list[str] = Field(default_factory=list)
    task_types: list[str] = Field(default_factory=list)
    input_types: list[str] = Field(default_factory=lambda: ["a2a.task_request"])
    output_types: list[str] = Field(default_factory=lambda: ["a2a.task_result"])
    # A2A always requires authentication — there is no anonymous task request.
    authentication_required: bool = True
    # The platform permission a caller needs to task this agent.
    required_permission: str = "agent:dispatch"
    healthy: bool = True
    status: str = "idle"

    def offers(self, capability: str) -> bool:
        return capability in self.capabilities


async def build_card(agent: BaseAgent) -> AgentCard:
    """Build a card from a live agent, including its current health."""
    description = (agent.__doc__ or "").strip().split("\n", 1)[0][:300]
    try:
        health = await agent.health_check()
        healthy = bool(health.get("healthy", True))
    except Exception:
        # A health probe that raises is itself the unhealthy signal — the card
        # is still produced so discovery never fails because one agent is sick.
        healthy = False

    caps = agent_capabilities(agent)
    return AgentCard(
        agent_id=agent.agent_type,
        name=agent.agent_type,
        version=getattr(agent, "version", "1.0.0"),
        description=description or f"{agent.agent_type} agent",
        # Privileged capabilities are never advertised over A2A: they are not
        # dispatchable this way, so listing them would misrepresent what the
        # card offers.
        capabilities=[c for c in caps if not is_privileged(c)],
        task_types=agent_task_types(agent),
        healthy=healthy,
        status=getattr(agent, "status").value
        if hasattr(getattr(agent, "status", None), "value")
        else "idle",
    )


async def discover(supervisor: Supervisor) -> list[AgentCard]:
    """Every registered agent's card. This is A2A discovery."""
    cards: list[AgentCard] = []
    for instances in supervisor.list_agent_instances().values():
        for agent in instances:
            cards.append(await build_card(agent))
    return cards


async def card_for(supervisor: Supervisor, agent_id: str) -> AgentCard | None:
    instances = supervisor.list_agent_instances().get(agent_id)
    if not instances:
        return None
    return await build_card(instances[0])


def cards_summary(cards: list[AgentCard]) -> dict[str, Any]:
    return {
        "count": len(cards),
        "healthy": sum(1 for c in cards if c.healthy),
        "agents": [c.model_dump() for c in cards],
    }
