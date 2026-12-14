```mermaid
flowchart TD
    spam([Spam or phish]) --> hammer["`**hammer** reports to Spamhaus and implicated platforms`"]
    hammer --> filter["`then filters future matching mail with Sieve`"]
    filter --> spamfolder["`then sweeps matching INBOX messages to Spam`"]
    baloney([Baloney]) --> unsubscribe["`**unsubscribe** via one-click endpoint`"]
    unsubscribe --> trash["`**sweep** matching INBOX messages to Trash`"]
    wiener([Wiener])
    ham([Ham])
```

* **Spam**: Did not provide email. Swing the hammer: `hammer sender@example.com`, adding
  `--phish` (or `--fish`) for credential theft to also report its links and alert phishing
  working groups. Web-form-only platforms, like Gmail, log a link to report by hand.
* **Baloney**: Provided email and might have (accidentally or under coupon duress) opted in.
  Unsubscribe and sweep to Trash.
* **Wiener**: Transactional email with potentially useful information like purchase price,
  delivery date, or both. TODO migrate and automate manual cashcal/finctrl rules.
* **Ham**: From a real person wanting to converse. TODO add them to the address book as needed.
  Remain vigilant for chain mail and account takeover misbehavior.

## Configuration

* `SPAMHAMMER_EMAIL_URLS`: `imaps://user%40example.com:password@imap.example.com` for IMAP and
  ManageSieve, then optionally `smtps://smtp.example.com` to email abuse reports, reusing the
  IMAP login unless given its own; without it, `hammer` emails no platform
* `SPAMHAUS_API_KEY`: created at https://auth.spamhaus.org/account
* Either starting with `off`, the default, skips its servers
