"""Exercise date-range reading without a mail server."""

from asyncio import run
from datetime import date
from inspect import unwrap
from unittest.mock import AsyncMock, patch

from aioimaplib import Response
from django.core.management import call_command
from pytest import CaptureFixture, mark

from hammer.management.commands.read_email import describe_email, read_email

LINKED = (
    '<p>See <a href="https://w-mt.co/a">order</a> '
    '<a href="https://w-mt.co/b"><img src="x.png"></a></p>'
)


def make_raw(content_type: str, body: str) -> bytes:
    return (
        'From: help@walmart.com\r\nDate: Thu, 12 Nov 2026 18:43:00 +0000\r\nSubject: Order\r\n'
        f'Content-Type: {content_type}\r\n\r\n{body}'
    ).encode()


@mark.parametrize(
    ('render', 'content_type', 'body', 'expected'),
    (
        ('html', 'text/plain', 'Qty 2 $7.52\n', 'Qty 2 $7.52'),
        ('text', 'text/plain', 'Qty 2 $7.52\n', 'Qty 2 $7.52'),
        (
            'text',
            'text/html',
            (
                '<style>p{}</style><table><tr><td>Nature&#39;s Own</td><td> Qty 2 </td>'
                '<td>$7.52</td></tr></table>\u200c'
            ),
            "|  |  |  |\n| --- | --- | --- |\n| Nature's Own | Qty 2 | $7.52 |",
        ),
        ('footnotes', 'text/html', LINKED, 'See order[1]\n\n[1]: https://w-mt.co/a'),
        ('html', 'text/html', LINKED, LINKED),
        ('text', 'text/html', LINKED, 'See order'),
    ),
)
def test_describe_email(render: str, content_type: str, body: str, expected: str) -> None:
    raw = make_raw(f'{content_type}; charset=utf-8', body)
    assert describe_email(raw, render) == (
        f'Date: Thu, 12 Nov 2026 18:43:00 +0000\nSubject: Order\n\n{expected}'
    )


@mark.parametrize(('render', 'expected'), (('html', LINKED), ('text', 'Plain')))
def test_describe_email_alternative(render: str, expected: str) -> None:
    raw = make_raw(
        'multipart/alternative; boundary=b',
        f'--b\r\nContent-Type: text/plain\r\n\r\nPlain\r\n'
        f'--b\r\nContent-Type: text/html\r\n\r\n{LINKED}\r\n--b--\r\n',
    )
    assert describe_email(raw, render).endswith(f'\n\n{expected}')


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
    ) == [bytes(raw)]
    imap.select.assert_awaited_once_with('"cashcal-mail"')
    imap.uid_search.assert_awaited_once_with(
        'FROM', '"help@walmart.com"', 'SINCE', '01-Oct-2026', 'BEFORE', '01-Dec-2026'
    )
    imap.uid.assert_awaited_once_with('FETCH', '4,5', 'BODY.PEEK[]')


def test_read_email_command(capsys: CaptureFixture[str]) -> None:
    with patch(
        'hammer.management.commands.read_email.read_email',
        new=AsyncMock(return_value=[make_raw('text/plain', 'One'), make_raw('text/html', LINKED)]),
    ):
        call_command(
            'read_email',
            'help@walmart.com',
            '--before=2026-12-01',
            '--render=footnotes',
            '--since=2026-10-01',
        )
    head = 'Date: Thu, 12 Nov 2026 18:43:00 +0000\nSubject: Order\n\n'
    rule = '-' * 72
    assert capsys.readouterr().out == (
        f'2 messages\n{rule}\n{head}One\n{rule}\n{head}See order[1]\n\n[1]: https://w-mt.co/a\n'
    )
