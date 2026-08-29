from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser, get_current_user
from app.database import get_db
from app.services import security_graph as graph_service

router = APIRouter(prefix="/security-graph", tags=["security-graph"])


@router.get("")
async def get_graph(
    user: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """
    The organization's security graph — nodes and edges built from real
    relationships only (FKs and threat-intel enrichment). Strictly org-scoped.
    """
    return await graph_service.build_graph(db, user.organization_id)


@router.get("/attack-paths")
async def get_attack_paths(
    user: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Evidence-based exposure paths — never imaginary attack paths."""
    return await graph_service.attack_paths(db, user.organization_id)


@router.get("/node/{node_type}/{node_id}/risk")
async def get_node_risk(
    node_type: str,
    node_id: str,
    user: CurrentUser = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """"Why is this asset risky?" — a real aggregation over its findings."""
    return await graph_service.node_risk_summary(db, user.organization_id, node_type, node_id)
