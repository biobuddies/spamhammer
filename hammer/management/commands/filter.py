"""File mail whose header contains a value into a folder, via a ManageSieve rule."""

from asyncio import run
from collections import Counter
from email import message_from_bytes, policy
from email.utils import parseaddr
from logging import getLogger
from re import sub

from aioimaplib import IMAP4_SSL
from django.core.management.base import BaseCommand, CommandParser

from hammer.hammer import ManageSieve, imap_session, sieve_session

logger = getLogger(__name__)


def insert_rule(script: str, header: str, value: str, folder: str) -> str:
    """Return script with the rule first after its requires, unless already present.

    Require fileinto only when missing, dropping repeated require lines left by earlier runs.
    """
    rule = 'if header :contains "%s" "%s" { fileinto "%s"; stop; }\n' % (header, value, folder)
    body = sub(r'\A(?:\s*(?:#[^\n]*\n|require\s[^;]*;))*\s*', '', script, count=1)
    lines = script[: len(script) - len(body)].splitlines(keepends=True)
    head = ''.join(
        line
        for index, line in enumerate(lines)
        if not line.startswith('require') or line not in lines[:index]
    )
    return (
        ('' if '"fileinto"' in head else 'require "fileinto";\n')
        + head
        + ('' if rule in body else rule)
        + body
    )


@sieve_session()
async def update_script(sieve: ManageSieve, header: str, value: str, folder: str) -> None:
    """Insert the rule into the active Sieve script, or a new spamhammer one."""
    active = next((name for name, *args in await sieve.listscripts() if args == ['ACTIVE']), None)
    name = active or 'spamhammer'
    script = (await sieve.getscript(f'"{name}"'))[0][0] if active else ''
    logger.info('Sieve %s before:\n%s', name, script)
    if (updated := insert_rule(script, header, value, folder)) == script:
        logger.info('Rule already present')
        return
    # Non-synchronizing literal, which RFC 5804 servers must accept
    literal = f'{{{len(updated.encode())}+}}\r\n{updated}'
    await sieve.checkscript(literal)
    await sieve.putscript(f'"{name}"', literal)
    if not active:
        await sieve.setactive(f'"{name}"')
    logger.info('Sieve %s after:\n%s', name, updated)


@imap_session()
async def check_folder(imap: IMAP4_SSL, folder: str) -> None:
    """Check the exact folder, without treating wildcard characters as a LIST pattern."""
    await imap.status(f'"{folder}"', '(UIDVALIDITY)')


@imap_session(off=Counter())
async def count_matches(imap: IMAP4_SSL, header: str, value: str) -> Counter[str]:
    """Count inbox senders whose header contains value, as the rule would match."""
    await imap.select('INBOX')
    numbers = (await imap.search('HEADER', f'"{header}"', f'"{value}"')).lines[0].decode().split()
    lines = (
        (await imap.fetch(','.join(numbers), 'BODY.PEEK[HEADER.FIELDS (FROM)]')).lines
        if numbers
        else []
    )
    return Counter(
        parseaddr(message_from_bytes(line, policy=policy.default)['From'])[1]
        for line in lines
        if isinstance(line, bytearray)
    )


class Command(BaseCommand):
    help = __doc__

    def add_arguments(self, parser: CommandParser) -> None:
        """Take a header, a value it contains, and a folder."""
        parser.add_argument('header', help='e.g. Received')
        parser.add_argument('value', help='e.g. mta.exacttarget.com')
        parser.add_argument('--backtest', action='store_true', help='count INBOX matches only')
        parser.add_argument('--folder', default='Junk', help='must already exist')

    def handle(
        self,
        *_args: object,
        backtest: bool,
        folder: str,
        header: str,
        value: str,
        **_options: object,
    ) -> None:
        """Count matches, or insert the rule."""
        run(self.handle_async(header, value, backtest=backtest, folder=folder))

    async def handle_async(self, header: str, value: str, *, backtest: bool, folder: str) -> None:
        """Check the destination and update the Sieve script in one event loop."""
        if backtest:
            senders = await count_matches(header, value) or Counter()
            print(
                f'{senders.total()} INBOX messages',
                *(f'{count} {sender}' for sender, count in senders.most_common()),
                sep='\n',
            )
            return
        await check_folder(folder)
        await update_script(header, value, folder)
