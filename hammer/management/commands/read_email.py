"""Print date, subject, and text of every message from a sender in a date range, read-only."""

from asyncio import run
from datetime import date
from email import message_from_bytes, policy
from email.message import EmailMessage
from html import unescape
from re import sub

from aioimaplib import IMAP4_SSL
from django.core.management.base import BaseCommand, CommandParser

from hammer.hammer import imap_session


def render_text(message: EmailMessage) -> str:
    """Prefer text/plain; otherwise strip HTML to one stripped line per text node."""
    if plain := message.get_body(('plain',)):
        return plain.get_content().strip()
    if not (html := message.get_body(('html',))):
        return ''
    markup = sub(r'(?is)<(style|script)\b.*?</\1>', '', html.get_content())
    text = unescape(sub(r'<[^>]+>', '\n', markup)).replace('‌', '')
    return '\n'.join(line.strip() for line in text.splitlines() if line.strip())


def describe_email(raw: bytes) -> str:
    """Head the rendered text with Date and Subject."""
    message = message_from_bytes(raw, policy=policy.default)
    assert isinstance(message, EmailMessage)
    return f'Date: {message["Date"]}\nSubject: {message["Subject"]}\n\n{render_text(message)}'


@imap_session(off=[])
async def read_email(
    imap: IMAP4_SSL, sender: str, *, before: date, folder: str, since: date
) -> list[str]:
    """Peek at matches so they stay unread; IMAP dates are inclusive SINCE, exclusive BEFORE."""
    await imap.select(f'"{folder}"')
    numbers = (
        (
            await imap.uid_search(
                'FROM',
                f'"{sender}"',
                'SINCE',
                since.strftime('%d-%b-%Y'),
                'BEFORE',
                before.strftime('%d-%b-%Y'),
            )
        )
        .lines[0]
        .decode()
        .split()
    )
    if not numbers:
        return []
    fetched = await imap.uid('FETCH', ','.join(numbers), 'BODY.PEEK[]')
    return [describe_email(bytes(line)) for line in fetched.lines if isinstance(line, bytearray)]


class Command(BaseCommand):
    help = __doc__

    def add_arguments(self, parser: CommandParser) -> None:
        """Take a sender and ISO dates."""
        parser.add_argument('sender', help='e.g. help@walmart.com')
        parser.add_argument('--before', required=True, type=date.fromisoformat, help='exclusive')
        parser.add_argument('--folder', default='INBOX')
        parser.add_argument('--since', required=True, type=date.fromisoformat, help='inclusive')

    def handle(
        self,
        *_args: object,
        before: date,
        folder: str,
        sender: str,
        since: date,
        **_options: object,
    ) -> None:
        """Separate messages with a rule line."""
        messages = run(read_email(sender, before=before, folder=folder, since=since)) or []
        print(f'{len(messages)} messages', *messages, sep='\n' + '-' * 72 + '\n')
