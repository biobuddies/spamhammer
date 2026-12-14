"""Report to Spamhaus and implicated platforms, filter future mail, and sweep to Spam."""

from asyncio import run, to_thread
from logging import getLogger
from os import environ, getpid
from smtplib import SMTP_SSL
from ssl import create_default_context
from urllib.parse import unquote

from django.core.management.base import BaseCommand, CommandError, CommandParser

from hammer.hammer import read_email_urls, report_after_delay
from hammer.management.commands.filter import update_script
from hammer.management.commands.sweep import cleanup_scope, sweep_summary
from hammer.platforms import compose_report, detect_platforms

logger = getLogger(__name__)


def send_platform_reports(spam: bytes, *, phish: bool) -> None:
    """Email each implicated platform via the smtps:// URL; log web forms to file by hand."""
    if not (urls := read_email_urls()):
        return
    imap, *others = urls
    if not (platforms := detect_platforms(spam, imap.hostname or '', phish=phish)):
        logger.info('No implicated platforms')
        return
    forms = [platform for platform in platforms if platform.abuse.startswith('https://')]
    for platform in forms:
        logger.warning('Report to %s by hand: %s', platform.name, platform.abuse)
    if not (emailed := [platform for platform in platforms if platform not in forms]):
        return
    if not (submission := next(iter(others), None)):
        logger.info('No smtps:// URL; skipped %s', ', '.join(platform.name for platform in emailed))
        return
    credentials = submission if submission.username else imap
    with SMTP_SSL(
        submission.hostname or '',
        submission.port or 465,
        context=create_default_context(),
        timeout=30,
    ) as smtp:
        smtp.login(unquote(credentials.username or ''), unquote(credentials.password or ''))
        for platform in emailed:
            smtp.send_message(
                compose_report(unquote(imap.username or ''), spam, platform, phish=phish)
            )
            logger.info('Emailed %s at %s', platform.name, platform.abuse)


async def filter_and_sweep(sender: str) -> None:
    """Add the From rule if missing, then move matching INBOX mail; skip after cancellation."""
    scope = cleanup_scope(sender)
    await update_script('From', scope if '@' in scope else f'@{scope}', 'Spam')
    print(await sweep_summary(sender, dry_run=False, folder='Spam'))


class Command(BaseCommand):
    help = __doc__

    def add_arguments(self, parser: CommandParser) -> None:
        """Take a spam argument, a cancellation window, and a threat type."""
        parser.add_argument('spam', help='sender address, then optionally a space and subject')
        parser.add_argument(
            '--delay-seconds', default=60, help='to cancel before reporting', type=int
        )
        threat = parser.add_mutually_exclusive_group()
        # --fish survives voice to text
        threat.add_argument('--phish', '--fish', action='store_true', help='also report links')
        threat.add_argument('--spam', action='store_false', dest='phish', help='default')

    def handle(
        self, *_args: object, delay_seconds: int, phish: bool, spam: str, **_options: object
    ) -> None:
        """Report the latest matching message, then filter and sweep regardless of failures."""
        run(self.handle_async(spam, delay_seconds=delay_seconds, phish=phish))

    async def handle_async(self, spam: str, *, delay_seconds: int, phish: bool) -> None:
        """Report, filter, and sweep in one event loop."""
        if delay_seconds < 0:
            raise CommandError('--delay-seconds must be nonnegative')
        sender, _, subject = spam.partition(' ')
        cleanup_scope(sender)
        logger.info('Reporting %s %r as %s', sender, subject, 'phish' if phish else 'spam')
        logger.info(
            'Cancel: %s',
            f'gh run cancel {run_id} --repo {environ["GITHUB_REPOSITORY"]}'
            if (run_id := environ.get('GITHUB_RUN_ID'))
            else f'kill {getpid()}',
        )
        try:
            message, _submission = await report_after_delay(
                sender, subject, delay_seconds, phish=phish
            )
            if message:
                await to_thread(send_platform_reports, message, phish=phish)
        except Exception:
            await filter_and_sweep(sender)
            raise
        await filter_and_sweep(sender)
