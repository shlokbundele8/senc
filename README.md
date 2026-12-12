# senc

Lock any file with a password. Unlock it with the same password.

```bash
pip install senc
```

## Use

```bash
senc holiday.zip        # locks it, makes holiday.zip.senc
senc holiday.zip.senc   # unlocks it, brings holiday.zip back
```

You never type "encrypt" or "decrypt". senc reads the name and works it out.
Your original file is never changed or deleted.

```
 ⠹  Deriving key from your password, 2048 MiB of memory
 ████████████████░░░░░░░░░░░░  58%  1.3 GB/s  4s left
 Locked 572.2 MB -> holiday.zip.senc
```

## In Python

```python
import senc

senc.encrypt_file("report.pdf", password="my long passphrase")
senc.decrypt_file("report.pdf.senc", password="my long passphrase")
```

Also `encrypt_bytes` and `decrypt_bytes`. Errors are `WrongPassword`,
`CorruptFile`, `NotSencFile` and `TargetExists`, all under `SencError`.

## Good to know

- **Any file, any size.** Photos, videos, databases, no extension at all.
  A 2 GB file takes about 3 seconds and does not fill up your memory.
- **Your password stays hidden.** Never shown as you type, never saved to
  your command history, a log, or an error message.
- **Offline.** No internet connection anywhere in it.
- **Tamper proof.** One altered byte and senc refuses to open the file,
  rather than giving you damaged data.
- **Lose the password and the file is gone.** No reset, no recovery, not
  even by us.

## Options

```bash
senc newpassword              # makes a password nobody can guess
senc file.pdf --confirm       # asks twice, in case of a typo
senc file.pdf --new           # output name taken? keep both
senc file.pdf --overwrite     # output name taken? replace it
senc file.pdf --profile balanced   # uses 256 MB instead of 2 GB
```

Without `--new` or `--overwrite`, senc stops rather than risk your files.
Profiles are recorded inside the locked file, so you never need to remember
which one you used.

## Is it secure?

It uses **Argon2id** and **AES-256-GCM**, two heavily reviewed standards,
joined carefully. Nothing homemade. It also holds up against quantum
computers.

The file format, the design choices and the reasoning are in
[TECHNICAL.md](TECHNICAL.md).

senc protects the file. It cannot protect you from malware on your machine
or from being asked for the password.

## Development

```bash
pip install -e ".[dev]"
pytest
```

## Credits

Built by **Shlok** and **Resonance**. resonance@nirvanatechnologies.in

MIT licensed.
