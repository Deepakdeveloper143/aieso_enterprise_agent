from __future__ import annotations

import logging
import re
import smtplib
import ssl
from abc import ABC, abstractmethod
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Any, Optional

from app.exceptions import AIESOBaseError

logger = logging.getLogger(__name__)

# ----------------------------------------------------------------------
# Delivery channels.
#
# The single most important rule in this module: **a notification never carries
# a secret, and never carries evidence.**
#
# An alert leaves the trust boundary. It lands in inboxes, chat rooms, SMS
# gateways, and third-party webhook endpoints — none of which are under the
# customer's control, several of which are indexed and searchable, and all of
# which outlive the incident. So the payload is deliberately thin: what
# happened, how bad, and a link back into the console where the detail lives
# behind authentication.
#
# `redact` enforces that at the boundary rather than trusting every caller to
# remember, because the one caller who forgets is the one that mails a
# credential to a distribution list.
# ----------------------------------------------------------------------


class ChannelError(AIESOBaseError):
    """Delivery failed."""

    def __init__(self, message: str, retryable: bool = True) -> None:
        super().__init__(message, code="NOTIFICATION_DELIVERY_FAILED")
        # Distinguishes "the SMTP server was briefly down" from "that address
        # does not exist". Retrying the second forever costs a channel its
        # retry budget and never succeeds.
        self.retryable = retryable


@dataclass(frozen=True)
class Message:
    """
    A notification prepared for delivery.

    Constructed only through `Message.build`, which redacts. A dataclass a
    caller can populate freely would let unredacted text reach a provider.
    """

    title: str
    body: str
    severity: str
    link: Optional[str] = None
    category: str = "system"

    @classmethod
    def build(
        cls,
        title: str,
        body: str,
        severity: str,
        link: Optional[str] = None,
        category: str = "system",
    ) -> "Message":
        return cls(
            title=redact(title)[:300],
            body=redact(body)[:4000],
            severity=severity,
            link=link,
            category=category,
        )


# Patterns for values that must never leave the boundary. Deliberately broad:
# a false redaction costs a reader some context they can get from the console,
# while a miss publishes a credential.
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{12,}", re.IGNORECASE), "Bearer [redacted]"),
    (re.compile(r"\beyJ[A-Za-z0-9._\-]{16,}"), "[redacted-jwt]"),
    (re.compile(r"\bgsk_[A-Za-z0-9]{12,}"), "[redacted-key]"),
    (re.compile(r"\bsk-[A-Za-z0-9]{12,}"), "[redacted-key]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}"), "[redacted-token]"),
    (re.compile(r"\baieso_(?:enr|dev)_[A-Za-z0-9._\-]{8,}"), "[redacted-aieso-credential]"),
    (re.compile(r"\bAIESO(?:-[A-Z0-9]{4}){4,}"), "[redacted-recovery-id]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "[redacted-private-key]"),
    (
        re.compile(
            r"\b(password|passwd|secret|token|api[_-]?key|credential)\b\s*[:=]\s*\S+",
            re.IGNORECASE,
        ),
        r"\1: [redacted]",
    ),
    # Long hex runs are hashes, keys, or dumps. None of them belong in an alert,
    # and a finding that needs one is a finding to open in the console.
    (re.compile(r"\b[A-Fa-f0-9]{40,}\b"), "[redacted-digest]"),
)


def redact(text: str) -> str:
    """
    Strip anything credential-shaped from outbound text.

    Applied at the channel boundary, not left to callers. Findings quote
    command lines and registry values verbatim, so the text reaching a
    notification is attacker-influenced content that has already passed through
    several layers — this is the last point at which it can be examined before
    it leaves.
    """
    if not text:
        return ""
    redacted = text
    for pattern, replacement in _SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


class DeliveryChannel(ABC):
    """One way of getting a message to a person."""

    channel_type: str = "base"
    # Whether this channel needs a credential from the vault. A channel that
    # does not is safe to configure without touching the vault at all.
    requires_credential: bool = True

    @abstractmethod
    async def send(
        self,
        message: Message,
        config: dict[str, Any],
        credential: Optional[str],
    ) -> Optional[str]:
        """
        Deliver, returning the provider's message id where one exists.

        Raises `ChannelError` on failure. The credential arrives as an argument
        rather than being read here, so a channel implementation never holds a
        vault handle and cannot read a secret it was not given.
        """

    @staticmethod
    def validate_config(config: dict[str, Any]) -> None:
        """Raise if the configuration cannot possibly work."""
        return None


class EmailChannel(DeliveryChannel):
    """
    SMTP delivery.

    `smtplib` rather than an async client: this runs in a worker thread, sends
    are infrequent, and adding an async SMTP dependency to a Windows endpoint
    agent to save a thread would be a poor trade.
    """

    channel_type = "email"

    @staticmethod
    def _resolve_host(config: dict[str, Any]) -> Optional[str]:
        """
        The SMTP host, deriving Amazon SES's endpoint from its region.

        SES is the first-class email provider, and it exposes an SMTP interface
        at `email-smtp.<region>.amazonaws.com`. When `provider` is `ses` and a
        region is given, the host is derived so an operator configures a region
        rather than memorising the endpoint. The SES SMTP username/password are
        still a vault credential like any other SMTP login.
        """
        host = config.get("host")
        if host:
            return str(host)
        if str(config.get("provider", "")).lower() == "ses" and config.get("region"):
            return f"email-smtp.{config['region']}.amazonaws.com"
        return None

    @staticmethod
    def validate_config(config: dict[str, Any]) -> None:
        if not EmailChannel._resolve_host(config):
            raise ChannelError(
                "An email channel needs 'host', or provider 'ses' with a 'region'.",
                retryable=False,
            )
        for field in ("from_address", "to_addresses"):
            if not config.get(field):
                raise ChannelError(
                    f"An email channel needs '{field}'.", retryable=False
                )
        if not isinstance(config.get("to_addresses"), list):
            raise ChannelError("'to_addresses' must be a list.", retryable=False)

    async def send(
        self, message: Message, config: dict[str, Any], credential: Optional[str]
    ) -> Optional[str]:
        import asyncio

        self.validate_config(config)
        return await asyncio.to_thread(self._send_sync, message, config, credential)

    def _send_sync(
        self, message: Message, config: dict[str, Any], credential: Optional[str]
    ) -> Optional[str]:
        email = EmailMessage()
        email["Subject"] = f"[AI-ESO {message.severity.upper()}] {message.title}"
        email["From"] = config["from_address"]
        email["To"] = ", ".join(config["to_addresses"])
        email.set_content(_plain_body(message))

        host = self._resolve_host(config)
        port = int(config.get("port", 587))
        use_tls = bool(config.get("use_tls", True))
        timeout = int(config.get("timeout_seconds", 20))

        try:
            with smtplib.SMTP(host, port, timeout=timeout) as server:
                if use_tls:
                    # Verified by default. An unverified STARTTLS is a
                    # comfortable illusion — it encrypts to whoever answered.
                    server.starttls(context=ssl.create_default_context())
                if credential and config.get("username"):
                    server.login(config["username"], credential)
                server.send_message(email)
        except (smtplib.SMTPAuthenticationError, smtplib.SMTPRecipientsRefused) as exc:
            # Bad credentials or a bad address will fail identically forever.
            raise ChannelError(f"SMTP rejected the message: {exc}", retryable=False)
        except (smtplib.SMTPException, OSError, ssl.SSLError) as exc:
            raise ChannelError(f"SMTP delivery failed: {exc}", retryable=True)
        return None


class WebhookChannel(DeliveryChannel):
    """
    Generic HTTP POST, and the base for Slack and Teams.

    The credential, when present, is sent as a bearer token rather than being
    interpolated into the URL — a URL reaches proxy logs and browser history in
    a way a header does not.
    """

    channel_type = "webhook"
    requires_credential = False

    @staticmethod
    def validate_config(config: dict[str, Any]) -> None:
        url = str(config.get("url") or "")
        if not url:
            raise ChannelError("A webhook channel needs 'url'.", retryable=False)
        if not url.startswith("https://"):
            # Plaintext HTTP would put alert content — hostnames, finding
            # titles, an internal topology sketch — on the wire in clear.
            raise ChannelError(
                "A webhook URL must use HTTPS.", retryable=False
            )

    def payload(self, message: Message) -> dict[str, Any]:
        return {
            "severity": message.severity,
            "category": message.category,
            "title": message.title,
            "body": message.body,
            "link": message.link,
            "source": "AI-ESO",
        }

    async def send(
        self, message: Message, config: dict[str, Any], credential: Optional[str]
    ) -> Optional[str]:
        self.validate_config(config)

        try:
            import httpx
        except ImportError:
            raise ChannelError(
                "Webhook delivery needs the 'httpx' package.", retryable=False
            )

        headers = {"Content-Type": "application/json"}
        if credential:
            headers["Authorization"] = f"Bearer {credential}"

        try:
            async with httpx.AsyncClient(
                timeout=float(config.get("timeout_seconds", 15))
            ) as client:
                response = await client.post(
                    config["url"], json=self.payload(message), headers=headers
                )
        except Exception as exc:
            raise ChannelError(f"Webhook request failed: {exc}", retryable=True)

        if response.status_code in (401, 403, 404, 410):
            # The endpoint is gone or refuses us. Retrying will not change that.
            raise ChannelError(
                f"Webhook endpoint refused the message ({response.status_code}).",
                retryable=False,
            )
        if response.status_code >= 400:
            raise ChannelError(
                f"Webhook returned {response.status_code}.", retryable=True
            )
        return response.headers.get("X-Message-Id")


class SlackChannel(WebhookChannel):
    """Slack incoming webhook, which expects its own payload shape."""

    channel_type = "slack"

    def payload(self, message: Message) -> dict[str, Any]:
        emoji = {
            "critical": ":rotating_light:",
            "high": ":warning:",
            "medium": ":large_orange_diamond:",
        }.get(message.severity, ":information_source:")

        blocks: list[dict[str, Any]] = [
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"{emoji} *{message.title}*\n{message.body[:2500]}",
                },
            }
        ]
        if message.link:
            blocks.append(
                {
                    "type": "context",
                    "elements": [
                        {"type": "mrkdwn", "text": f"Open in AI-ESO: {message.link}"}
                    ],
                }
            )
        return {"text": f"{emoji} {message.title}", "blocks": blocks}


class TeamsChannel(WebhookChannel):
    """Microsoft Teams incoming webhook."""

    channel_type = "teams"

    def payload(self, message: Message) -> dict[str, Any]:
        colour = {
            "critical": "D93025",
            "high": "E8710A",
            "medium": "F9AB00",
        }.get(message.severity, "5F6368")

        card: dict[str, Any] = {
            "@type": "MessageCard",
            "@context": "https://schema.org/extensions",
            "themeColor": colour,
            "summary": message.title,
            "sections": [
                {
                    "activityTitle": f"AI-ESO — {message.severity.upper()}",
                    "activitySubtitle": message.title,
                    "text": message.body[:2500],
                }
            ],
        }
        if message.link:
            card["potentialAction"] = [
                {
                    "@type": "OpenUri",
                    "name": "Open in AI-ESO",
                    "targets": [{"os": "default", "uri": message.link}],
                }
            ]
        return card


class SmsChannel(DeliveryChannel):
    """
    SMS via a Twilio-compatible provider.

    Deliberately the thinnest payload of any channel. An SMS is delivered to a
    device that may be unlocked on a desk, arrives through carriers with no
    confidentiality guarantee, and is often mirrored to a laptop — so it carries
    severity and a title, never a body.
    """

    channel_type = "sms"

    @staticmethod
    def validate_config(config: dict[str, Any]) -> None:
        for field in ("account_sid", "from_number", "to_numbers"):
            if not config.get(field):
                raise ChannelError(f"An SMS channel needs '{field}'.", retryable=False)

    async def send(
        self, message: Message, config: dict[str, Any], credential: Optional[str]
    ) -> Optional[str]:
        self.validate_config(config)
        if not credential:
            raise ChannelError(
                "SMS delivery needs an auth token from the vault.", retryable=False
            )

        try:
            import httpx
        except ImportError:
            raise ChannelError("SMS delivery needs the 'httpx' package.", retryable=False)

        # Truncated hard. What the recipient needs is "something critical
        # happened, go and look" — the detail lives behind authentication.
        text = f"AI-ESO {message.severity.upper()}: {message.title}"[:140]
        sid = config["account_sid"]
        url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json"

        sent: list[str] = []
        try:
            async with httpx.AsyncClient(timeout=20.0) as client:
                for number in config["to_numbers"]:
                    response = await client.post(
                        url,
                        data={"From": config["from_number"], "To": number, "Body": text},
                        auth=(sid, credential),
                    )
                    if response.status_code >= 400:
                        raise ChannelError(
                            f"SMS provider returned {response.status_code}.",
                            retryable=response.status_code >= 500,
                        )
                    sent.append(str(response.json().get("sid", "")))
        except ChannelError:
            raise
        except Exception as exc:
            raise ChannelError(f"SMS delivery failed: {exc}", retryable=True)

        return ",".join(filter(None, sent)) or None


class WhatsAppChannel(DeliveryChannel):
    """
    WhatsApp Business delivery via a Twilio-compatible provider.

    Business-initiated messages must use an approved template, so `template` is
    the message body when set — free text to a user who has not messaged first
    is rejected by the provider, and quietly failing every alert is worse than
    saying so. Like SMS, the payload is thin: severity and title, never a body,
    because the message lands on a personal device outside the trust boundary.

    Not free: WhatsApp Business conversations are billed per the provider's
    pricing. Nothing here implies otherwise.
    """

    channel_type = "whatsapp"

    @staticmethod
    def validate_config(config: dict[str, Any]) -> None:
        for field in ("account_sid", "from_number", "to_numbers"):
            if not config.get(field):
                raise ChannelError(
                    f"A WhatsApp channel needs '{field}'.", retryable=False
                )
        if not isinstance(config.get("to_numbers"), list):
            raise ChannelError("'to_numbers' must be a list.", retryable=False)

    async def send(
        self, message: Message, config: dict[str, Any], credential: Optional[str]
    ) -> Optional[str]:
        self.validate_config(config)
        if not credential:
            raise ChannelError(
                "WhatsApp delivery needs an auth token from the vault.", retryable=False
            )

        try:
            import httpx
        except ImportError:
            raise ChannelError(
                "WhatsApp delivery needs the 'httpx' package.", retryable=False
            )

        # An approved template is required for business-initiated messages. When
        # one is configured it is used verbatim (with the title substituted);
        # otherwise a thin default that mirrors the SMS payload.
        template = config.get("template")
        if template:
            text = str(template).replace("{{title}}", message.title).replace(
                "{{severity}}", message.severity.upper()
            )[:600]
        else:
            text = f"AI-ESO {message.severity.upper()}: {message.title}"[:600]

        sid = config["account_sid"]
        url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json"

        def _wa(number: str) -> str:
            return number if number.startswith("whatsapp:") else f"whatsapp:{number}"

        sent: list[str] = []
        try:
            async with httpx.AsyncClient(timeout=20.0) as client:
                for number in config["to_numbers"]:
                    response = await client.post(
                        url,
                        data={
                            "From": _wa(config["from_number"]),
                            "To": _wa(number),
                            "Body": text,
                        },
                        auth=(sid, credential),
                    )
                    if response.status_code >= 400:
                        raise ChannelError(
                            f"WhatsApp provider returned {response.status_code}.",
                            retryable=response.status_code >= 500,
                        )
                    sent.append(str(response.json().get("sid", "")))
        except ChannelError:
            raise
        except Exception as exc:
            raise ChannelError(f"WhatsApp delivery failed: {exc}", retryable=True)

        return ",".join(filter(None, sent)) or None


class PushChannel(DeliveryChannel):
    """
    Browser / desktop push via Firebase Cloud Messaging.

    The FCM server key is the credential and is read from the vault at send
    time — it never reaches the browser. Device registration tokens are not
    stored on the channel; the service injects the organization's enabled
    tokens into `config['tokens']` before delivery, so a revoked device stops
    receiving on its next send rather than at the next restart.

    A push carries only what a lock screen should: title and a one-line body,
    plus a link the app opens behind authentication.
    """

    channel_type = "push"

    # Legacy FCM HTTP endpoint. Simple server-key auth; when an installation is
    # on FCM HTTP v1 it configures a webhook relay instead. Absent an FCM
    # project the channel is simply never configured and reports NOT CONFIGURED.
    _FCM_URL = "https://fcm.googleapis.com/fcm/send"

    @staticmethod
    def validate_config(config: dict[str, Any]) -> None:
        # Tokens are injected by the service from the registration table, so a
        # freshly created channel legitimately has none yet — nothing to
        # validate here beyond the provider being one we speak.
        provider = str(config.get("provider", "fcm")).lower()
        if provider != "fcm":
            raise ChannelError(
                f"Unsupported push provider {provider!r}; only 'fcm' is supported.",
                retryable=False,
            )

    async def send(
        self, message: Message, config: dict[str, Any], credential: Optional[str]
    ) -> Optional[str]:
        self.validate_config(config)
        if not credential:
            raise ChannelError(
                "Push delivery needs an FCM server key from the vault.", retryable=False
            )

        tokens = [t for t in (config.get("tokens") or []) if t]
        if not tokens:
            # No registered devices is not a failure of the channel — there is
            # simply nobody to push to. Reported as a non-retryable skip-shaped
            # error so it is visible without burning the retry budget.
            raise ChannelError(
                "No push devices are registered for this organization.", retryable=False
            )

        try:
            import httpx
        except ImportError:
            raise ChannelError(
                "Push delivery needs the 'httpx' package.", retryable=False
            )

        payload = {
            "registration_ids": tokens[:500],
            "notification": {
                "title": f"AI-ESO {message.severity.upper()}",
                "body": message.title[:180],
            },
            "data": {"link": message.link or "", "severity": message.severity},
        }
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                response = await client.post(
                    self._FCM_URL,
                    json=payload,
                    headers={
                        "Authorization": f"key={credential}",
                        "Content-Type": "application/json",
                    },
                )
        except Exception as exc:
            raise ChannelError(f"Push request failed: {exc}", retryable=True)

        if response.status_code in (401, 403):
            raise ChannelError(
                "FCM rejected the server key.", retryable=False
            )
        if response.status_code >= 400:
            raise ChannelError(
                f"FCM returned {response.status_code}.",
                retryable=response.status_code >= 500,
            )
        body = response.json() if response.content else {}
        return str(body.get("multicast_id")) if body.get("multicast_id") else None


class DesktopChannel(DeliveryChannel):
    """
    An in-app notification for the desktop client.

    Delivery is the database write the caller already performed — the client
    polls or receives it over the monitoring stream. It exists as a channel so
    that "notify the console" is expressed the same way as every other route,
    rather than being a special case every caller has to remember.
    """

    channel_type = "desktop"
    requires_credential = False

    async def send(
        self, message: Message, config: dict[str, Any], credential: Optional[str]
    ) -> Optional[str]:
        return None


_REGISTRY: dict[str, DeliveryChannel] = {
    channel.channel_type: channel
    for channel in (
        EmailChannel(),
        WebhookChannel(),
        SlackChannel(),
        TeamsChannel(),
        SmsChannel(),
        WhatsAppChannel(),
        PushChannel(),
        DesktopChannel(),
    )
}


def get_channel(channel_type: str) -> DeliveryChannel:
    channel = _REGISTRY.get(channel_type)
    if channel is None:
        raise ChannelError(
            f"Unknown channel type {channel_type!r}. Available: "
            f"{', '.join(sorted(_REGISTRY))}",
            retryable=False,
        )
    return channel


def available_channels() -> list[dict[str, Any]]:
    return [
        {
            "channel_type": channel.channel_type,
            "requires_credential": channel.requires_credential,
        }
        for channel in sorted(_REGISTRY.values(), key=lambda c: c.channel_type)
    ]


def _plain_body(message: Message) -> str:
    parts = [
        message.body,
        "",
        f"Severity: {message.severity}",
        f"Category: {message.category}",
    ]
    if message.link:
        parts += ["", f"Open in AI-ESO: {message.link}"]
    parts += [
        "",
        "This alert is deliberately brief. Findings, evidence, and any action "
        "you can take are in the AI-ESO console, behind authentication.",
    ]
    return "\n".join(parts)
