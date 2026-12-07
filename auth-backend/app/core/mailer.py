"""Outgoing e-mail for recovery and address verification.

One small interface, three providers chosen by MAIL_PROVIDER:

  none    nothing is sent; `configured()` is False, so callers do not mint a code nobody can receive
  smtp    a real SMTP server (STARTTLS or SSL). The password may come from a file (MAIL_SMTP_PASSWORD_FILE)
  memory  keeps messages in a list (tests only; refused in production)

A message body may hold a one-time code, so it is never logged: only the recipient domain and the outcome are.
Sending runs in a worker thread (smtplib blocks) with a hard timeout, and a failure raises MailError, never anything
that carries the message.
"""
from __future__ import annotations

import asyncio
import smtplib
import ssl
from dataclasses import dataclass
from email.message import EmailMessage
from pathlib import Path
from typing import Protocol

import structlog

from app.core.config import settings

logger = structlog.get_logger(__name__)


class MailError(Exception):
    """The message could not be handed to the mail server."""


@dataclass(frozen=True)
class Mail:
    to: str
    subject: str
    text: str


class Mailer(Protocol):
    def configured(self) -> bool: ...

    async def send(self, mail: Mail) -> None: ...


class NullMailer:
    def configured(self) -> bool:
        return False

    async def send(self, mail: Mail) -> None:  # pragma: no cover - callers check configured()
        raise MailError("no mail provider is configured")


class MemoryMailer:
    """Tests only. `sent` holds every message in order."""

    def __init__(self) -> None:
        self.sent: list[Mail] = []
        self.fail_with: Exception | None = None

    def configured(self) -> bool:
        return True

    async def send(self, mail: Mail) -> None:
        if self.fail_with is not None:
            raise MailError("simulated delivery failure") from self.fail_with
        self.sent.append(mail)


def _password() -> str:
    if settings.MAIL_SMTP_PASSWORD_FILE:
        try:
            return Path(settings.MAIL_SMTP_PASSWORD_FILE).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise MailError("the mail password file cannot be read") from exc
    return settings.MAIL_SMTP_PASSWORD


class SmtpMailer:
    def configured(self) -> bool:
        return bool(settings.MAIL_SMTP_HOST and settings.MAIL_FROM)

    def _send_blocking(self, mail: Mail) -> None:
        message = EmailMessage()
        message["From"] = settings.MAIL_FROM
        message["To"] = mail.to
        message["Subject"] = mail.subject
        message.set_content(mail.text)
        timeout = settings.MAIL_SMTP_TIMEOUT_SECONDS
        try:
            if settings.MAIL_SMTP_SSL:
                client: smtplib.SMTP = smtplib.SMTP_SSL(
                    settings.MAIL_SMTP_HOST, settings.MAIL_SMTP_PORT, timeout=timeout, context=ssl.create_default_context(),
                )
            else:
                client = smtplib.SMTP(settings.MAIL_SMTP_HOST, settings.MAIL_SMTP_PORT, timeout=timeout)
            with client:
                if settings.MAIL_SMTP_STARTTLS and not settings.MAIL_SMTP_SSL:
                    client.starttls(context=ssl.create_default_context())
                if settings.MAIL_SMTP_USERNAME:
                    client.login(settings.MAIL_SMTP_USERNAME, _password())
                client.send_message(message)
        except (OSError, smtplib.SMTPException) as exc:
            raise MailError(f"the mail server refused or did not answer ({type(exc).__name__})") from exc

    async def send(self, mail: Mail) -> None:
        await asyncio.to_thread(self._send_blocking, mail)


_memory = MemoryMailer()


def get_mailer() -> Mailer:
    provider = settings.MAIL_PROVIDER
    if provider == "smtp":
        return SmtpMailer()
    if provider == "memory":
        if settings.is_production:
            raise RuntimeError("MAIL_PROVIDER=memory is for tests and is refused in production")
        return _memory
    return NullMailer()


def memory_mailer() -> MemoryMailer:
    return _memory


def domain_of(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower() if "@" in address else "-"


async def deliver(mail: Mail, *, kind: str) -> bool:
    """Sends one message. True = handed to the server. False = not sent (nothing configured, or the server failed);
    the reason is logged without the address or the body."""
    mailer = get_mailer()
    if not mailer.configured():
        logger.warning("mail.not_configured", kind=kind)
        return False
    try:
        await mailer.send(mail)
    except MailError as exc:
        logger.warning("mail.delivery_failed", kind=kind, domain=domain_of(mail.to), reason=str(exc))
        return False
    logger.info("mail.sent", kind=kind, domain=domain_of(mail.to))
    return True
