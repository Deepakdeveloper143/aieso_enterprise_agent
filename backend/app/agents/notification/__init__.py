"""
AI-ESO Notification Agent.

Records alerts and delivers them to people.

**Nothing sensitive leaves the trust boundary.** An alert lands in inboxes, chat
rooms, SMS gateways, and third-party webhook endpoints — none under the
customer's control, several indexed and searchable, all outliving the incident.
So the payload is deliberately thin: what happened, how bad, and a link back
into the console where evidence lives behind authentication. `redact()` enforces
that at the channel boundary rather than trusting each caller, because the one
caller who forgets is the one that mails a credential to a distribution list.

**Credentials live in the vault, not in channel config.** `create_channel`
refuses credential-shaped configuration keys outright; a channel references a
vault secret by name and the sender reads it per delivery under an audited
access. A rotated credential then takes effect on the next send rather than at
the next restart.

**The alert is recorded before anything is sent.** A failed delivery must not
lose the fact that something happened, and the console reads the table rather
than depending on email having worked.

**Repeats are folded, not resent.** An alert firing five hundred times is one
alert with a count. The failure this prevents is not noise for its own sake — it
is a channel muted on Tuesday and a real alert missed on Thursday.

**A channel that keeps failing is disabled.** A dead webhook otherwise consumes
the retry budget a working channel's transient failure needs, and keeps failing
silently while everyone assumes alerts are landing. The agent then reports the
disabling, because that too is silent by nature.
"""

from app.agents.notification.agent import NotificationAgent
from app.agents.notification.channels import (
    ChannelError,
    DeliveryChannel,
    DesktopChannel,
    EmailChannel,
    Message,
    SlackChannel,
    SmsChannel,
    TeamsChannel,
    WebhookChannel,
    available_channels,
    get_channel,
    redact,
)
from app.agents.notification.service import (
    DispatchResult,
    NotificationError,
    NotificationService,
)

__all__ = [
    "NotificationAgent",
    "ChannelError",
    "DeliveryChannel",
    "DesktopChannel",
    "EmailChannel",
    "Message",
    "SlackChannel",
    "SmsChannel",
    "TeamsChannel",
    "WebhookChannel",
    "available_channels",
    "get_channel",
    "redact",
    "DispatchResult",
    "NotificationError",
    "NotificationService",
]
