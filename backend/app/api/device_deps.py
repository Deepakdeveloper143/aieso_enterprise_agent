from __future__ import annotations

import logging
from typing import Optional

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.management.enrollment import (
    DeviceAuthError,
    DeviceIdentity,
    EnrollmentService,
)
from app.observability.middleware import client_ip
from app.observability.context import bind_context

logger = logging.getLogger(__name__)

# ----------------------------------------------------------------------
# The device plane's authentication boundary.
#
# Kept entirely separate from `app.api.deps`, which authenticates people. The
# separation is the point: an endpoint agent authenticates as a device and
# receives exactly one authority — to act as that device. It holds no role, no
# permissions, and no organization-wide reach.
#
# If endpoints authenticated with user tokens instead, compromising a single
# laptop would yield a credential with that user's authority over the entire
# tenant. There is no route in this module that can widen a device's scope,
# because `DeviceIdentity` carries nothing that could be widened.
# ----------------------------------------------------------------------

_device_bearer = HTTPBearer(auto_error=False, scheme_name="DeviceCredential")


def _unauthenticated() -> HTTPException:
    # One response for every failure mode — unknown, revoked, expired,
    # malformed. Distinguishing them would let anything that can reach this
    # endpoint probe for which guessed credentials once corresponded to a real
    # device.
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Device authentication failed.",
        headers={"WWW-Authenticate": "Bearer"},
    )


async def get_current_device(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_device_bearer),
    db: AsyncSession = Depends(get_db),
) -> DeviceIdentity:
    """
    Resolve the calling endpoint from its device credential.

    The device row is re-read on every request rather than trusted from a
    cached identity: a revoked device must stop collecting tasks immediately,
    not whenever something happens to expire.
    """
    if credentials is None or not credentials.credentials:
        raise _unauthenticated()

    service = EnrollmentService(db)
    try:
        identity = await service.authenticate(
            credentials.credentials, ip_address=client_ip(request)
        )
    except DeviceAuthError as exc:
        logger.info(
            "Device authentication refused (%s) from %s.", exc.reason, client_ip(request)
        )
        raise _unauthenticated()

    request.state.device_identity = identity

    # Joins the correlation context so every log line and metric emitted while
    # serving this endpoint carries the device and its tenant, the same way a
    # user request does.
    bind_context(
        organization_id=identity.organization_id,
        component="endpoint-agent",
    )
    return identity


async def get_active_device(
    identity: DeviceIdentity = Depends(get_current_device),
) -> DeviceIdentity:
    """
    A device that is not isolated.

    Applied to the routes that carry ordinary work. An isolated endpoint keeps
    its management channel — heartbeats, task collection, and the operations
    explicitly marked as permitted while isolated — because isolation that also
    cut off management would be a one-way door needing a desk visit to undo.
    """
    if identity.is_isolated:
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="This device is isolated; only management operations are accepted.",
        )
    return identity
