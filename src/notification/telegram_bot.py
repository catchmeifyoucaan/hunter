"""
Telegram notification bot for findings alerts.
"""

import asyncio
from telegram import Bot, InlineKeyboardButton, InlineKeyboardMarkup
from typing import Dict, Any
import structlog
from src.config.settings import settings
from src.models.finding import Finding, Severity

logger = structlog.get_logger()


class TelegramNotifier:
    """
    Telegram bot for sending finding notifications.

    Sends alerts to private channel for triage with interactive buttons.
    """

    def __init__(self):
        if not settings.TELEGRAM_BOT_TOKEN:
            raise ValueError("TELEGRAM_BOT_TOKEN not configured")

        self.bot = Bot(token=settings.TELEGRAM_BOT_TOKEN)
        self.private_chat_id = settings.TELEGRAM_PRIVATE_CHAT_ID
        self.public_chat_id = settings.TELEGRAM_PUBLIC_CHAT_ID

    async def send_finding_alert(
        self, finding: Finding, dashboard_url: str | None = None
    ) -> str | None:
        """
        Send finding alert to private Telegram channel.

        Args:
            finding: Finding object to alert about
            dashboard_url: Optional link to internal dashboard

        Returns:
            Message ID if sent successfully, None otherwise
        """
        if not self.private_chat_id:
            logger.warning("Private chat ID not configured, skipping notification")
            return None

        message = self._format_finding_message(finding, dashboard_url)
        keyboard = self._create_action_keyboard(finding)

        try:
            result = await self.bot.send_message(
                chat_id=self.private_chat_id,
                text=message,
                parse_mode="Markdown",
                reply_markup=keyboard,
                disable_web_page_preview=True,
            )

            logger.info(
                "Finding alert sent",
                finding_id=str(finding.id),
                severity=finding.severity,
                message_id=result.message_id,
            )

            return str(result.message_id)

        except Exception as e:
            logger.error(
                "Failed to send Telegram alert", finding_id=str(finding.id), error=str(e)
            )
            return None

    def _format_finding_message(self, finding: Finding, dashboard_url: str | None) -> str:
        """Format finding as Telegram message."""
        # Emoji based on severity
        severity_emoji = {
            Severity.CRITICAL: "🔴",
            Severity.HIGH: "🟠",
            Severity.MEDIUM: "🟡",
            Severity.LOW: "🔵",
            Severity.INFO: "⚪",
        }

        emoji = severity_emoji.get(finding.severity, "⚪")

        # Build message
        lines = [
            f"{emoji} *{finding.severity.upper()}* Finding",
            f"",
            f"*Title:* {finding.title}",
            f"*Asset:* `{finding.asset.fqdn if finding.asset else 'N/A'}`",
            f"*Confidence:* {finding.confidence:.2f}",
            f"*Type:* {finding.vulnerability_type or 'Unknown'}",
            f"",
            f"*Evidence:*",
        ]

        # Add evidence snippet (truncated and masked if needed)
        evidence_snippet = str(finding.evidence.get("snippet", ""))[:300]
        lines.append(f"```\n{evidence_snippet}\n```")

        # Add templates matched
        if finding.templates_matched:
            templates_str = ", ".join(finding.templates_matched[:3])
            lines.append(f"*Templates:* {templates_str}")

        # Add AI flag
        if finding.created_by_ai:
            lines.append(f"🤖 *AI Generated*")

        # Add dashboard link
        if dashboard_url:
            lines.append(f"")
            lines.append(f"[View in Dashboard]({dashboard_url})")

        return "\n".join(lines)

    def _create_action_keyboard(self, finding: Finding) -> InlineKeyboardMarkup:
        """Create inline keyboard with action buttons."""
        keyboard = [
            [
                InlineKeyboardButton("✅ Acknowledge", callback_data=f"ack:{finding.id}"),
                InlineKeyboardButton("👤 Assign to Me", callback_data=f"assign:{finding.id}"),
            ],
            [
                InlineKeyboardButton("❌ False Positive", callback_data=f"fp:{finding.id}"),
                InlineKeyboardButton("🔄 Request Confirmation", callback_data=f"confirm:{finding.id}"),
            ],
        ]

        return InlineKeyboardMarkup(keyboard)

    async def send_simple_message(self, message: str, private: bool = True) -> None:
        """Send a simple text message."""
        chat_id = self.private_chat_id if private else self.public_chat_id

        if not chat_id:
            logger.warning("Chat ID not configured")
            return

        try:
            await self.bot.send_message(chat_id=chat_id, text=message, parse_mode="Markdown")
            logger.info("Simple message sent", private=private)
        except Exception as e:
            logger.error("Failed to send simple message", error=str(e))

    async def close(self):
        """Close bot connection."""
        # Telegram Bot doesn't require explicit closing, but good practice
        pass


# Sync wrapper for use in non-async contexts
class TelegramNotifierSync:
    """Synchronous wrapper for TelegramNotifier."""

    def __init__(self):
        self.notifier = TelegramNotifier()

    def send_finding_alert(self, finding: Finding, dashboard_url: str | None = None) -> str | None:
        """Sync wrapper for send_finding_alert."""
        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)

        return loop.run_until_complete(self.notifier.send_finding_alert(finding, dashboard_url))

    def send_simple_message(self, message: str, private: bool = True) -> None:
        """Sync wrapper for send_simple_message."""
        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)

        loop.run_until_complete(self.notifier.send_simple_message(message, private))
