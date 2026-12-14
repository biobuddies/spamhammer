from asyncio import CancelledError, get_running_loop
from collections import Counter
from email import message_from_bytes, policy
from logging import INFO
from os import getpid
from pathlib import Path
from unittest.mock import ANY, AsyncMock, MagicMock, Mock

from django.core.exceptions import ImproperlyConfigured
from django.core.management import call_command
from django.core.management.base import CommandError
from pytest import LogCaptureFixture, MonkeyPatch, mark, raises

from hammer import hammer
from hammer.hammer import Json
from hammer.management.commands import hammer as hammer_command
from hammer.management.commands import sweep
from hammer.management.commands.hammer import send_platform_reports
from hammer.platforms import PLATFORMS, Platform, compose_report, detect_platforms, extract_links

SPAM = (Path(__file__).parent / 'spam' / 'thealphapaths.eml').read_bytes()
AUTHENTICATED_SPAM = (
    b'Authentication-Results: biobuddi.es (amavis);\r\n'
    b' dkim=pass (2048-bit key) header.d=s51.y.mc.salesforce.com;\r\n'
    b' dkim=pass header.d=exacttarget.com\r\n' + SPAM
)


@mark.parametrize('key', ('off', 'off until I find it'))
def test_hammer_off(caplog: LogCaptureFixture, key: str, monkeypatch: MonkeyPatch) -> None:
    monkeypatch.delenv('SPAMHAMMER_EMAIL_URLS', raising=False)
    monkeypatch.setenv('SPAMHAUS_API_KEY', key)
    with caplog.at_level(INFO):
        call_command('hammer', 'contact@news.unchartedvalues.com')
    assert 'SPAMHAMMER_EMAIL_URLS off' in caplog.text
    assert 'SPAMHAUS_API_KEY off' in caplog.text


@mark.parametrize(
    ('spam', 'logged'),
    (
        ('contact@news.unchartedvalues.com', "contact@news.unchartedvalues.com ''"),
        (
            'contact@news.unchartedvalues.com Solar is dead.',
            "contact@news.unchartedvalues.com 'Solar is dead.'",
        ),
        (
            'contact@news.unchartedvalues.com  Re: Solar is dead. ',
            "contact@news.unchartedvalues.com ' Re: Solar is dead. '",
        ),
    ),
)
def test_hammer_spam(caplog: LogCaptureFixture, logged: str, spam: str) -> None:
    with caplog.at_level(INFO):
        call_command('hammer', spam)
    assert f'Reporting {logged}' in caplog.text


def test_hammer_rejects_empty_key(monkeypatch: MonkeyPatch) -> None:
    monkeypatch.delenv('SPAMHAMMER_EMAIL_URLS', raising=False)
    monkeypatch.setenv('SPAMHAUS_API_KEY', '')
    with raises(ImproperlyConfigured):
        call_command('hammer', 'contact@news.unchartedvalues.com')


def test_hammer_logs_cancel_command(caplog: LogCaptureFixture, monkeypatch: MonkeyPatch) -> None:
    monkeypatch.setenv('GITHUB_REPOSITORY', 'biobuddies/spamhammer')
    monkeypatch.setenv('GITHUB_RUN_ID', '42')
    with caplog.at_level(INFO):
        call_command('hammer', 'contact@news.unchartedvalues.com')
    assert 'Cancel: gh run cancel 42 --repo biobuddies/spamhammer' in caplog.text


def test_hammer_logs_kill_command(caplog: LogCaptureFixture, monkeypatch: MonkeyPatch) -> None:
    monkeypatch.delenv('GITHUB_RUN_ID', raising=False)
    with caplog.at_level(INFO):
        call_command('hammer', 'contact@news.unchartedvalues.com')
    assert f'Cancel: kill {getpid()}' in caplog.text


def test_hammer_rejects_negative_delay(monkeypatch: MonkeyPatch) -> None:
    monkeypatch.setattr(hammer, 'fetch_spam', fetch := AsyncMock())
    with raises(CommandError, match='nonnegative'):
        call_command('hammer', 'contact@news.unchartedvalues.com', '--delay-seconds=-1')
    fetch.assert_not_awaited()


@mark.parametrize('submission', ({'id': 'abc'}, {}, None))
def test_hammer_filters_and_sweeps_regardless_of_result(
    monkeypatch: MonkeyPatch, submission: Json | None
) -> None:
    loops = []

    async def submit(*_args: object, **_kwargs: object) -> tuple[bytes, Json]:
        loops.append(get_running_loop())
        if submission is None:
            raise CommandError('Report failed')
        return b'email', submission

    async def move(*_args: object, **_kwargs: object) -> Counter[str]:
        loops.append(get_running_loop())
        return Counter()

    monkeypatch.setattr(hammer_command, 'report_after_delay', submit)
    monkeypatch.setattr(sweep, 'sweep', cleanup := AsyncMock(side_effect=move))
    monkeypatch.setattr(hammer_command, 'update_script', rule := AsyncMock())
    if submission is None:
        with raises(CommandError, match='Report failed'):
            call_command('hammer', 'contact@news.unchartedvalues.com')
    else:
        call_command('hammer', 'contact@news.unchartedvalues.com')
    rule.assert_awaited_once_with('From', '@news.unchartedvalues.com', 'Spam')
    cleanup.assert_awaited_once_with(
        'contact@news.unchartedvalues.com', dry_run=False, folder='Spam'
    )
    assert loops[0] is loops[1]


def test_hammer_sweeps_after_smtp_failure(monkeypatch: MonkeyPatch) -> None:
    monkeypatch.setattr(
        hammer_command, 'report_after_delay', AsyncMock(return_value=(b'email', {}))
    )
    monkeypatch.setattr(
        hammer_command, 'send_platform_reports', send := Mock(side_effect=OSError('SMTP failed'))
    )
    monkeypatch.setattr(sweep, 'sweep', cleanup := AsyncMock(return_value=Counter()))
    monkeypatch.setattr(hammer_command, 'update_script', rule := AsyncMock())
    with raises(OSError, match='SMTP failed'):
        call_command('hammer', 'contact@news.unchartedvalues.com')
    send.assert_called_once_with(b'email', phish=False)
    rule.assert_awaited_once_with('From', '@news.unchartedvalues.com', 'Spam')
    cleanup.assert_awaited_once_with(
        'contact@news.unchartedvalues.com', dry_run=False, folder='Spam'
    )


PHISH = (
    b'Authentication-Results: biobuddi.es (amavis); dkim=pass (2048-bit key)\r\n'
    b' header.d=torque360.co\r\n'
    b'Received: from xtrwhzxn.outbound-mail.sendgrid.net'
    b' (xtrwhzxn.outbound-mail.sendgrid.net [167.89.14.162])\r\n'
    b'\tby mx.biobuddi.es (Postfix) with ESMTPS id C54306B\r\n'
    b'From: Service <noreply@torque360.co>\r\n'
    b'Reply-To: Service <chabaha.nd2@gmail.com>\r\n'
    b'Subject: OpenAI : Update payment method\r\n'
    b'Content-Type: text/html; charset=utf-8\r\n\r\n'
    b'<a href="https://u1.ct.sendgrid.net/ls/click?upn=x">Update payment method</a>'
    b'<a href="https://sitenasuikeda.heteml.net/CHAT/">Update</a>'
    b'<a href="https://sitenasuikeda.heteml.net/CHAT/">Again</a>'
    b'<img src="https://u1.ct.sendgrid.net/wf/open?upn=y">'
)


def name(platforms: list[Platform]) -> list[str]:
    return [platform.name for platform in platforms]


@mark.parametrize(
    ('header', 'platforms'),
    (
        (
            b'Authentication-Results: biobuddi.es; dkim=pass header.d=alv174.mta.exacttarget.com',
            ['Salesforce Marketing Cloud'],
        ),
        (
            b'Authentication-Results: imap.biobuddi.es; DKIM=PASS header.d=s51.y.mc.salesforce.com',
            ['Salesforce Marketing Cloud'],
        ),
        (b'Authentication-Results: biobuddi.es; dkim=fail header.d=exacttarget.com', []),
        (b'Authentication-Results: sender.example; dkim=pass header.d=exacttarget.com', []),
        (b'Authentication-Results: biobuddi.es; dkim=pass header.d=exacttarget.com.example', []),
        (b'Received: from alv174.mta.exacttarget.com', []),
        (b'DKIM-Signature: v=1; d=s51.y.mc.salesforce.com;', []),
        (
            (
                b'Authentication-Results: biobuddi.es; dkim=none\r\n'
                b'Authentication-Results: biobuddi.es; dkim=pass header.d=exacttarget.com'
            ),
            [],
        ),
        (
            b'Received: from o1.sendgrid.net (o1.sendgrid.net [1.2.3.4]) by mx.biobuddi.es',
            ['Twilio SendGrid'],
        ),
        (b'Received: from o1.sendgrid.net (o1.sendgrid.net [1.2.3.4]) by mx.sender.example', []),
        (b'Received: from mx.biobuddi.es (mx.biobuddi.es [10.0.0.1]) by imap.biobuddi.es', []),
        (b'Reply-To: Scammer <scammer@gmail.com>', ['Gmail']),
    ),
)
def test_detect_platforms(header: bytes, platforms: list[str]) -> None:
    spam = header + b'\r\n\r\nAct now'
    assert name(detect_platforms(spam, 'imap.biobuddi.es', phish=False)) == platforms


@mark.parametrize(
    ('phish', 'platforms'),
    (
        (False, ['Gmail', 'Twilio SendGrid', 'Torque360']),
        (
            True,
            [
                'Anti-Phishing WG',
                'Gmail',
                'heteml via Council of Anti-Phishing Japan',
                'Twilio SendGrid',
                'Torque360',
            ],
        ),
    ),
)
def test_detect_phishing_platforms(phish: bool, platforms: list[str]) -> None:
    assert name(detect_platforms(PHISH, 'imap.biobuddi.es', phish=phish)) == platforms


def test_extract_links_skips_tracking() -> None:
    assert extract_links(PHISH) == ['https://sitenasuikeda.heteml.net/CHAT/']


@mark.parametrize(
    ('phish', 'feedback_type', 'subject'),
    (
        (False, b'abuse', 'Abuse report: 83 parcels. One company.'),
        (True, b'fraud', 'Phishing report: 83 parcels. One company.'),
    ),
)
def test_compose_report(feedback_type: bytes, phish: bool, subject: str) -> None:
    serialized = compose_report('busybuddy@biobuddi.es', SPAM, PLATFORMS[3], phish=phish).as_bytes()
    report = message_from_bytes(serialized, policy=policy.default)
    assert (report['From'], report['To'], report['Subject']) == (
        'busybuddy@biobuddi.es',
        'abuse@salesforce.com',
        subject,
    )
    assert report.get_content_type() == 'multipart/report'
    assert report.get_param('report-type') == 'feedback-report'
    assert [part.get_content_type() for part in report.iter_parts()] == [
        'text/plain',
        'message/feedback-report',
        'message/rfc822',
    ]
    assert b'Feedback-Type: %s\nUser-Agent: spamhammer\nVersion: 1\n' % feedback_type in serialized
    assert b'Received: from alv174.mta.exacttarget.com' in serialized


@mark.parametrize(
    ('submission', 'login_pair'),
    (
        ('smtps://smtp.biobuddi.es', ('busybuddy@biobuddi.es', 'secret')),
        ('smtps://buddy%40biobuddi.es:other@smtp.biobuddi.es', ('buddy@biobuddi.es', 'other')),
    ),
)
def test_send_platform_reports(
    caplog: LogCaptureFixture,
    login_pair: tuple[str, str],
    monkeypatch: MonkeyPatch,
    submission: str,
) -> None:
    monkeypatch.setattr(hammer_command, 'SMTP_SSL', smtp_class := MagicMock())
    monkeypatch.setenv(
        'SPAMHAMMER_EMAIL_URLS',
        f'imaps://busybuddy%40biobuddi.es:secret@imap.biobuddi.es, {submission}',
    )
    with caplog.at_level(INFO):
        send_platform_reports(PHISH, phish=True)
    smtp_class.assert_called_once_with('smtp.biobuddi.es', 465, context=ANY, timeout=30)
    smtp = smtp_class.return_value.__enter__.return_value
    smtp.login.assert_called_once_with(*login_pair)
    assert [
        (call.args[0]['From'], call.args[0]['To']) for call in smtp.send_message.call_args_list
    ] == [
        ('busybuddy@biobuddi.es', 'reportphishing@apwg.org'),
        ('busybuddy@biobuddi.es', 'info@antiphishing.jp'),
        ('busybuddy@biobuddi.es', 'abuse@sendgrid.com'),
        ('busybuddy@biobuddi.es', 'info@torque360.co'),
    ]
    assert 'Report to Gmail by hand: https://support.google.com/mail/contact/abuse' in caplog.text


def test_platform_reports_need_submission(
    caplog: LogCaptureFixture, monkeypatch: MonkeyPatch
) -> None:
    monkeypatch.setenv('SPAMHAMMER_EMAIL_URLS', 'imaps://busybuddy:secret@imap.biobuddi.es')
    with caplog.at_level(INFO):
        send_platform_reports(AUTHENTICATED_SPAM, phish=False)
    assert 'No smtps:// URL; skipped Salesforce Marketing Cloud' in caplog.text


def test_platform_reports_need_evidence(
    caplog: LogCaptureFixture, monkeypatch: MonkeyPatch
) -> None:
    monkeypatch.setenv('SPAMHAMMER_EMAIL_URLS', 'imaps://busybuddy:secret@imap.biobuddi.es')
    with caplog.at_level(INFO):
        send_platform_reports(b'Received: from mail.biobuddi.es\r\n\r\nHi', phish=False)
    assert 'No implicated platforms' in caplog.text


@mark.parametrize(
    ('options', 'phish'),
    (((), False), (('--spam',), False), (('--phish',), True), (('--fish',), True)),
)
def test_hammer_threat_type(
    monkeypatch: MonkeyPatch, options: tuple[str, ...], phish: bool
) -> None:
    monkeypatch.setattr(
        hammer_command, 'report_after_delay', submit := AsyncMock(return_value=(None, {}))
    )
    call_command('hammer', 'contact@news.unchartedvalues.com', '--delay-seconds=0', *options)
    submit.assert_awaited_once_with('contact@news.unchartedvalues.com', '', 0, phish=phish)


def test_hammer_rejects_phish_and_spam() -> None:
    with raises(CommandError, match='not allowed with'):
        call_command('hammer', 'contact@news.unchartedvalues.com', '--phish', '--spam')


def test_hammer_cancel_skips_filter_and_sweep(monkeypatch: MonkeyPatch) -> None:
    monkeypatch.setattr(hammer_command, 'report_after_delay', AsyncMock(side_effect=CancelledError))
    monkeypatch.setattr(hammer_command, 'update_script', rule := AsyncMock())
    monkeypatch.setattr(sweep, 'sweep', cleanup := AsyncMock())
    with raises(CancelledError):
        call_command('hammer', 'contact@news.unchartedvalues.com')
    rule.assert_not_awaited()
    cleanup.assert_not_awaited()
