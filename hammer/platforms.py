"""Detect who carried or hosts abuse, from receiver-added headers and message content."""

from collections.abc import Callable
from email import message_from_bytes, policy
from email.message import EmailMessage, Message
from email.mime.message import MIMEMessage
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formatdate, getaddresses, make_msgid
from re import findall, search, sub
from typing import NamedTuple, cast
from urllib.parse import urlparse


def within(host: str, *domains: str) -> bool:
    """Match a domain or its subdomains, never a lookalike suffix."""
    return any(host == domain or host.endswith(f'.{domain}') for domain in domains)


class Evidence(NamedTuple):
    dkim: frozenset[str]
    link_hosts: frozenset[str]
    phish: bool
    relay: str
    reply_domains: frozenset[str]


class Platform(NamedTuple):
    abuse: str
    detect: Callable[[Evidence], bool]
    name: str
    tracking: tuple[str, ...] = ()


SALESFORCE = ('exacttarget.com', 'exct.net', 'mc.salesforce.com', 'mktg.salesforce.com')
SENDGRID = ('sendgrid.net',)
# Alphabetized by name
PLATFORMS = (
    Platform('reportphishing@apwg.org', lambda evidence: evidence.phish, 'Anti-Phishing WG'),
    Platform(
        'https://support.google.com/mail/contact/abuse',
        lambda evidence: bool(evidence.reply_domains & {'gmail.com', 'googlemail.com'}),
        'Gmail',
    ),
    # GMO Pepabo publishes no abuse address; JPCERT/CC handles takedowns for the council
    Platform(
        'info@antiphishing.jp',
        lambda evidence: (
            evidence.phish
            and any(within(host, 'heteml.jp', 'heteml.net') for host in evidence.link_hosts)
        ),
        'heteml via Council of Anti-Phishing Japan',
    ),
    Platform(
        'abuse@salesforce.com',
        lambda evidence: any(within(domain, *SALESFORCE) for domain in evidence.dkim),
        'Salesforce Marketing Cloud',
        SALESFORCE,
    ),
    Platform(
        'abuse@sendgrid.com',
        lambda evidence: within(evidence.relay, *SENDGRID),
        'Twilio SendGrid',
        SENDGRID,
    ),
    # Published on torque360.co, which lists no abuse@ address
    Platform(
        'info@torque360.co',
        lambda evidence: any(within(domain, 'torque360.co') for domain in evidence.dkim),
        'Torque360',
    ),
)


def extract_links(spam: bytes) -> list[str]:
    """List distinct http(s) hrefs, skipping platform click and open tracking."""
    # policy.default parses into EmailMessage, which typeshed cannot see
    message = cast('EmailMessage', message_from_bytes(spam, policy=policy.default))
    bodies = (
        part.get_content()
        for part in message.walk()
        if part.get_content_type() in {'text/html', 'text/plain'}
    )
    links = (
        link
        for body in bodies
        for link in findall(r"""href\s*=\s*["']?(https?://[^"'\s>]+)""", body)
    )
    tracking = tuple(domain for platform in PLATFORMS for domain in platform.tracking)
    return list(
        dict.fromkeys(
            link for link in links if not within(urlparse(link).hostname or '', *tracking)
        )
    )


def gather_evidence(spam: bytes, imap_host: str, *, phish: bool) -> Evidence:
    """Trust only the receiver's topmost Authentication-Results and its inbound Received hop."""
    message = message_from_bytes(spam)
    trusted = imap_host.casefold().rstrip('.')
    receiver = trusted.removeprefix('imap.')
    authority, _, methods = str(message.get('Authentication-Results', '')).partition(';')
    dkim = (
        findall(
            r'(?:^|;)\s*dkim(?:/\d+)?\s*=\s*pass\s+[^;]*?\bheader\.d\s*=\s*([a-z0-9.-]+)',
            sub(r'\([^()]*\)', '', methods).casefold(),
        )
        if trusted and authority.casefold().split()[:1] in ([trusted], [receiver])
        else []
    )
    hops = (
        search(
            r'\(([a-z0-9.-]+\.[a-z]+) \[[0-9a-f.:]+\]\)\s+by\s+([a-z0-9.-]+)', str(hop).casefold()
        )
        for hop in message.get_all('Received', [])
    )
    relay = next(
        (
            hop[1]
            for hop in hops
            if hop and within(hop[2], receiver) and not within(hop[1], receiver)
        ),
        '',
    )
    return Evidence(
        frozenset(dkim),
        frozenset(urlparse(link).hostname or '' for link in extract_links(spam)),
        phish,
        relay,
        frozenset(
            address.rpartition('@')[2].casefold()
            for _name, address in getaddresses(
                message.get_all('From', []) + message.get_all('Reply-To', [])
            )
        ),
    )


def detect_platforms(spam: bytes, imap_host: str, *, phish: bool) -> list[Platform]:
    """Return every platform the evidence implicates."""
    evidence = gather_evidence(spam, imap_host, phish=phish)
    return [platform for platform in PLATFORMS if platform.detect(evidence)]


def compose_report(sender: str, spam: bytes, platform: Platform, *, phish: bool) -> MIMEMultipart:
    """Wrap spam, complete with headers, in an RFC 5965 abuse or fraud report."""
    original = message_from_bytes(spam)
    feedback = Message()
    feedback['Feedback-Type'] = 'fraud' if phish else 'abuse'
    feedback['User-Agent'] = 'spamhammer'
    feedback['Version'] = '1'
    report = MIMEMultipart(
        'report',
        None,
        [
            MIMEText(
                f'Attached is {"phishing" if phish else "unsolicited"} email for {platform.name}.\n'
            ),
            MIMEMessage(feedback, 'feedback-report'),
            MIMEMessage(original),
        ],
        report_type='feedback-report',
    )
    report['Date'] = formatdate()
    report['From'] = sender
    report['Message-ID'] = make_msgid(domain=sender.rpartition('@')[2])
    report['Subject'] = (
        f'{"Phishing" if phish else "Abuse"} report: {original["Subject"] or "unsolicited email"}'
    )
    report['To'] = platform.abuse
    return report
