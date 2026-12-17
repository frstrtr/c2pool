# Security policy

## Reporting a vulnerability

Do not post details of a vulnerability in a public issue or pull request.
Encrypt the report to the release key and send it by direct message to the
bot https://t.me/c2pool_dev_bot. Open the bot and press Start first. Send the
encrypted file as one document (`.asc`, `.txt` or `.gpg`, at most 64 KB); if
you cannot send a file, paste the ASCII-armored text. The bot replies
"Received." to each message it keeps.

- Key fingerprint: `99556F8DE6AD66057A1A10EC50AB1379285EFE76`
- Public key: [docs/keys/release-key-99556F8D.asc](docs/keys/release-key-99556F8D.asc)

Import the key and print its fingerprint:

```sh
gpg --import docs/keys/release-key-99556F8D.asc
gpg --fingerprint 99556F8DE6AD66057A1A10EC50AB1379285EFE76
```

gpg prints the fingerprint in groups of four characters. Check that it
matches the one above. If it does not, stop. Then encrypt the report:

```sh
gpg --encrypt --armor --recipient 99556F8DE6AD66057A1A10EC50AB1379285EFE76 report.txt
```

gpg may say there is no assurance the key belongs to the named user and ask
whether to use it anyway. Answer `y` once the fingerprint matches. This
writes `report.txt.asc`. Send that file to the bot.

## What to include

- The version or commit, the coin and the binary affected.
- What an attacker can do, and what the attacker needs to do it.
- Steps, a test or a log that reproduce it.
- Whether you want to be credited, and under what name.

## What happens next

We acknowledge the report and work on a fix. The fix ships in a release.
If you want credit, the release notes name you.
