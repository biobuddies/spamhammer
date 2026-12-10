"""Exercise date-range reading without a mail server."""

from asyncio import run
from datetime import date
from inspect import unwrap
from unittest.mock import AsyncMock, patch

from aioimaplib import Response
from django.core.management import call_command
from pytest import CaptureFixture, mark

from hammer.management.commands.read_email import describe_email, read_email


@mark.parametrize(
    ('content_type', 'body', 'expected'),
    (
        ('text/plain', 'Qty 2 $7.52\n', 'Qty 2 $7.52'),
        (
            'text/html',
            '<style>p{}</style><p>Nature&#39;s Own</p>\n<td> Qty 2 </td><td>$7.52</td>‌',
            "Nature's Own\nQty 2\n$7.52",
        ),
    ),
)
def test_describe_email(content_type: str, body: str, expected: str) -> None:
    raw = (
        'From: help@walmart.com\r\nDate: Thu, 12 Nov 2026 18:43:00 +0000\r\n'
        f'Subject: Order\r\nContent-Type: {content_type}; charset=utf-8\r\n\r\n{body}'
    ).encode()
    assert describe_email(raw) == (
        f'Date: Thu, 12 Nov 2026 18:43:00 +0000\nSubject: Order\n\n{expected}'
    )


def test_read_email() -> None:
    raw = bytearray(b'From: help@walmart.com\r\nDate: x\r\nSubject: Order\r\n\r\nBody')
    imap = AsyncMock()
    imap.select.return_value = Response('OK', [])
    imap.uid_search.return_value = Response('OK', [b'4 5'])
    imap.uid.return_value = Response('OK', [b'FETCH', raw, b'Done'])
    assert run(
        unwrap(read_email)(
            imap,
            'help@walmart.com',
            before=date(2026, 12, 1),
            folder='cashcal-mail',
            since=date(2026, 10, 1),
        )
    ) == ['Date: x\nSubject: Order\n\nBody']
    imap.select.assert_awaited_once_with('"cashcal-mail"')
    imap.uid_search.assert_awaited_once_with(
        'FROM', '"help@walmart.com"', 'SINCE', '01-Oct-2026', 'BEFORE', '01-Dec-2026'
    )
    imap.uid.assert_awaited_once_with('FETCH', '4,5', 'BODY.PEEK[]')


def test_read_email_command(capsys: CaptureFixture[str]) -> None:
    with patch(
        'hammer.management.commands.read_email.read_email',
        new=AsyncMock(return_value=['one', 'two']),
    ):
        call_command('read_email', 'help@walmart.com', '--before=2026-12-01', '--since=2026-10-01')
    assert capsys.readouterr().out == f'2 messages\n{"-" * 72}\none\n{"-" * 72}\ntwo\n'
