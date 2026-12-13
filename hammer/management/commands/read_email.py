"""Print date, subject, and text of every message from a sender in a date range, read-only."""

from asyncio import run
from datetime import date
from email import message_from_bytes, policy
from email.message import EmailMessage
from io import BytesIO
from re import Match, sub
from typing import cast

from aioimaplib import IMAP4_SSL
from django.core.management.base import BaseCommand, CommandParser
from markitdown import MarkItDown, StreamInfo

from hammer.hammer import imap_session


def footnote_links(markdown: str) -> str:
    """Replace each inline link with a numbered marker, listing the URLs after the text."""
    urls: list[str] = []

    def mark(match: Match[str]) -> str:
        urls.append(match[2])
        return f'{match[1]}[{len(urls)}]'

    text = sub(r'\[((?:\\.|[^\]\\])*)\]\((\S+?)(?: "(?:\\.|[^"\\])*")?\)', mark, markdown)
    notes = (f'[{number}]: {url}' for number, url in enumerate(urls, 1))
    return '\n'.join([text, '', *notes]) if urls else text


def render_text(message: EmailMessage, render: str) -> str:
    """Prefer text/plain, except for html; convert HTML to Markdown, keeping table rows whole."""
    if not (part := message.get_body(('html', 'plain') if render == 'html' else ('plain', 'html'))):
        return ''
    if render == 'html' or part.get_content_subtype() == 'plain':
        return part.get_content().strip()
    markdown = (
        MarkItDown()
        .convert_stream(
            BytesIO(part.get_content().encode()),
            stream_info=StreamInfo(charset='utf-8', extension='.html'),
            strip=['img'] if render == 'footnotes' else ['a', 'img'],
        )
        .markdown.replace('\u200c', '')
        .strip()
    )
    return footnote_links(markdown) if render == 'footnotes' else markdown


def describe_email(raw: bytes, render: str) -> str:
    """Head the rendered text with Date and Subject."""
    message = cast('EmailMessage', message_from_bytes(raw, policy=policy.default))
    return (
        f'Date: {message["Date"]}\nSubject: {message["Subject"]}\n\n{render_text(message, render)}'
    )


@imap_session(off=[])
async def read_email(
    imap: IMAP4_SSL, sender: str, *, before: date, folder: str, since: date
) -> list[bytes]:
    """Peek at matches so they stay unread; IMAP dates are inclusive SINCE, exclusive BEFORE."""
    await imap.select(f'"{folder}"')
    since_text, before_text = (day.strftime('%d-%b-%Y') for day in (since, before))
    search = await imap.uid_search(
        'FROM', f'"{sender}"', 'SINCE', since_text, 'BEFORE', before_text
    )
    numbers = search.lines[0].decode().split()
    if not numbers:
        return []
    fetched = await imap.uid('FETCH', ','.join(numbers), 'BODY.PEEK[]')
    return [bytes(line) for line in fetched.lines if isinstance(line, bytearray)]


class Command(BaseCommand):
    help = __doc__

    def add_arguments(self, parser: CommandParser) -> None:
        """Take a sender and ISO dates."""
        parser.add_argument('sender', help='e.g. help@walmart.com')
        parser.add_argument('--before', required=True, type=date.fromisoformat, help='exclusive')
        parser.add_argument('--folder', default='INBOX')
        parser.add_argument(
            '--render',
            choices=('footnotes', 'html', 'text'),
            default='text',
            help='text drops links; footnotes numbers them; html prints the raw HTML part',
        )
        parser.add_argument('--since', required=True, type=date.fromisoformat, help='inclusive')

    def handle(
        self,
        *_args: object,
        before: date,
        folder: str,
        render: str,
        sender: str,
        since: date,
        **_options: object,
    ) -> None:
        """Separate messages with a rule line."""
        raws = run(read_email(sender, before=before, folder=folder, since=since)) or []
        messages = [describe_email(raw, render) for raw in raws]
        print(f'{len(messages)} messages', *messages, sep='\n' + '-' * 72 + '\n')
