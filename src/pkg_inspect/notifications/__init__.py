"""Notification system for pkg-inspect."""

from __future__ import annotations

import abc
import json
import smtplib
import ssl
from dataclasses import dataclass
from datetime import datetime
from email.message import EmailMessage
from typing import Any
from urllib import request

from ..models import Severity


@dataclass
class Notification:
    """A notification to be sent."""

    title: str
    message: str
    severity: Severity = Severity.LOW
    project_id: str | None = None
    package_name: str | None = None
    ecosystem: str | None = None
    metadata: dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}
        self.timestamp = datetime.now()


class NotificationChannel(abc.ABC):
    """Base class for notification channels."""

    @abc.abstractmethod
    def send(self, notification: Notification) -> bool:
        """Send a notification. Returns True on success."""

    @abc.abstractmethod
    def test(self) -> bool:
        """Test the channel configuration."""


class WebhookChannel(NotificationChannel):
    """Generic webhook notification channel."""

    def __init__(self, url: str, headers: dict[str, str] | None = None, template: str | None = None):
        self.url = url
        self.headers = headers or {"Content-Type": "application/json"}
        self.template = template

    def send(self, notification: Notification) -> bool:
        payload = self._format_payload(notification)
        try:
            req = request.Request(
                self.url,
                data=json.dumps(payload).encode("utf-8"),
                headers=self.headers,
                method="POST",
            )
            with request.urlopen(req, timeout=10) as response:
                return 200 <= response.status < 300
        except Exception:
            return False

    def test(self) -> bool:
        test_notification = Notification(
            title="pkg-inspect Test",
            message="This is a test notification from pkg-inspect",
            severity=Severity.LOW,
        )
        return self.send(test_notification)

    def _format_payload(self, notification: Notification) -> dict:
        if self.template:
            # Simple template substitution
            import string
            template = string.Template(self.template)
            message = template.safe_substitute(
                title=notification.title,
                message=notification.message,
                severity=notification.severity.value,
                project=notification.project_id or "",
                package=notification.package_name or "",
                ecosystem=notification.ecosystem or "",
                timestamp=notification.timestamp.isoformat(),
            )
            return {"text": message}
        return {
            "title": notification.title,
            "message": notification.message,
            "severity": notification.severity.value,
            "project_id": notification.project_id,
            "package_name": notification.package_name,
            "ecosystem": notification.ecosystem,
            "timestamp": notification.timestamp.isoformat(),
            "metadata": notification.metadata,
        }


class DiscordChannel(NotificationChannel):
    """Discord webhook notification channel."""

    def __init__(self, webhook_url: str, username: str = "pkg-inspect", avatar_url: str | None = None):
        self.webhook_url = webhook_url
        self.username = username
        self.avatar_url = avatar_url

    def send(self, notification: Notification) -> bool:
        color_map = {
            Severity.CRITICAL: 0xFF0000,
            Severity.HIGH: 0xFF8C00,
            Severity.MEDIUM: 0xFFD700,
            Severity.LOW: 0x00FF00,
            Severity.NONE: 0x808080,
            Severity.UNKNOWN: 0x808080,
        }
        color = color_map.get(notification.severity, 0x808080)

        embed = {
            "title": notification.title,
            "description": notification.message,
            "color": color,
            "timestamp": notification.timestamp.isoformat(),
            "fields": [],
        }

        if notification.project_id:
            embed["fields"].append({"name": "Project", "value": notification.project_id, "inline": True})
        if notification.package_name:
            embed["fields"].append({"name": "Package", "value": notification.package_name, "inline": True})
        if notification.ecosystem:
            embed["fields"].append({"name": "Ecosystem", "value": notification.ecosystem, "inline": True})
        embed["fields"].append({"name": "Severity", "value": notification.severity.value.upper(), "inline": True})

        payload = {
            "username": self.username,
            "embeds": [embed],
        }
        if self.avatar_url:
            payload["avatar_url"] = self.avatar_url

        try:
            req = request.Request(
                self.webhook_url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with request.urlopen(req, timeout=10) as response:
                return 200 <= response.status < 300
        except Exception:
            return False

    def test(self) -> bool:
        test_notification = Notification(
            title="pkg-inspect Test",
            message="This is a test notification from pkg-inspect",
            severity=Severity.LOW,
        )
        return self.send(test_notification)


class TelegramChannel(NotificationChannel):
    """Telegram bot notification channel."""

    def __init__(self, bot_token: str, chat_id: str):
        self.bot_token = bot_token
        self.chat_id = chat_id
        self.api_url = f"https://api.telegram.org/bot{bot_token}/sendMessage"

    def send(self, notification: Notification) -> bool:
        severity_emoji = {
            Severity.CRITICAL: "🔴",
            Severity.HIGH: "🟠",
            Severity.MEDIUM: "🟡",
            Severity.LOW: "🟢",
            Severity.NONE: "⚪",
            Severity.UNKNOWN: "⚪",
        }
        emoji = severity_emoji.get(notification.severity, "⚪")

        text = f"{emoji} *{notification.title}*\n\n{notification.message}"
        if notification.project_id:
            text += f"\n📁 Project: `{notification.project_id}`"
        if notification.package_name:
            text += f"\n📦 Package: `{notification.package_name}`"
        if notification.ecosystem:
            text += f"\n🔧 Ecosystem: `{notification.ecosystem}`"
        text += f"\n🕐 Time: {notification.timestamp.strftime('%Y-%m-%d %H:%M:%S')}"

        payload = {
            "chat_id": self.chat_id,
            "text": text,
            "parse_mode": "Markdown",
        }

        try:
            req = request.Request(
                self.api_url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with request.urlopen(req, timeout=10) as response:
                return 200 <= response.status < 300
        except Exception:
            return False

    def test(self) -> bool:
        test_notification = Notification(
            title="pkg-inspect Test",
            message="This is a test notification from pkg-inspect",
            severity=Severity.LOW,
        )
        return self.send(test_notification)


class EmailChannel(NotificationChannel):
    """Email notification channel via SMTP."""

    def __init__(
        self,
        smtp_host: str,
        smtp_port: int,
        username: str,
        password: str,
        from_addr: str,
        to_addrs: list[str],
        use_tls: bool = True,
    ):
        self.smtp_host = smtp_host
        self.smtp_port = smtp_port
        self.username = username
        self.password = password
        self.from_addr = from_addr
        self.to_addrs = to_addrs
        self.use_tls = use_tls

    def send(self, notification: Notification) -> bool:
        msg = EmailMessage()
        msg["Subject"] = f"[pkg-inspect] {notification.title}"
        msg["From"] = self.from_addr
        msg["To"] = ", ".join(self.to_addrs)

        severity_emoji = {
            Severity.CRITICAL: "🔴",
            Severity.HIGH: "🟠",
            Severity.MEDIUM: "🟡",
            Severity.LOW: "🟢",
            Severity.NONE: "⚪",
            Severity.UNKNOWN: "⚪",
        }
        emoji = severity_emoji.get(notification.severity, "⚪")

        body = f"""{emoji} {notification.title}

{notification.message}

"""
        if notification.project_id:
            body += f"Project: {notification.project_id}\n"
        if notification.package_name:
            body += f"Package: {notification.package_name}\n"
        if notification.ecosystem:
            body += f"Ecosystem: {notification.ecosystem}\n"
        body += f"Severity: {notification.severity.value.upper()}\n"
        body += f"Time: {notification.timestamp.strftime('%Y-%m-%d %H:%M:%S')}\n"

        msg.set_content(body)

        try:
            context = ssl.create_default_context()
            with smtplib.SMTP(self.smtp_host, self.smtp_port) as server:
                if self.use_tls:
                    server.starttls(context=context)
                server.login(self.username, self.password)
                server.send_message(msg)
            return True
        except Exception:
            return False

    def test(self) -> bool:
        test_notification = Notification(
            title="pkg-inspect Test",
            message="This is a test notification from pkg-inspect",
            severity=Severity.LOW,
        )
        return self.send(test_notification)


class NotificationManager:
    """Manage multiple notification channels with deduplication and cooldown."""

    def __init__(self, storage):
        self.storage = storage
        self.channels: list[NotificationChannel] = []
        self._last_sent: dict[str, datetime] = {}

    def add_channel(self, channel: NotificationChannel) -> None:
        self.channels.append(channel)

    def remove_channel(self, channel: NotificationChannel) -> None:
        if channel in self.channels:
            self.channels.remove(channel)

    def send(self, notification: Notification, cooldown_seconds: int = 3600) -> dict[str, bool]:
        """Send notification to all channels with cooldown."""
        results = {}
        key = f"{notification.project_id}:{notification.package_name}:{notification.title}"

        # Check cooldown
        last = self._last_sent.get(key)
        if last and (datetime.now() - last).total_seconds() < cooldown_seconds:
            # Still in cooldown
            return {channel.__class__.__name__: False for channel in self.channels}

        for channel in self.channels:
            try:
                success = channel.send(notification)
                results[channel.__class__.__name__] = success
            except Exception:
                results[channel.__class__.__name__] = False

        if any(results.values()):
            self._last_sent[key] = datetime.now()

        return results

    def test_all(self) -> dict[str, bool]:
        """Test all channels."""
        results = {}
        for channel in self.channels:
            try:
                results[channel.__class__.__name__] = channel.test()
            except Exception:
                results[channel.__class__.__name__] = False
        return results