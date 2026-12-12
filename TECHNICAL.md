# senc: technical notes

The design, the file format, and why each choice was made. You do not need
any of this to use senc. See [README.md](README.md) for that.

This file exists because the interesting question about an encryption tool
is never "what does it do" but "why should anyone trust it".

## Use it from the command line

Just name the file. senc works out what you meant.

```bash
senc holiday-photos.zip      # locks it, makes holiday-photos.zip.senc
senc holiday-photos.zip.senc  # unlocks it, brings the zip back
```

That is the whole tool. It asks for the password once, nothing is shown on
screen while you type, and your original file is never changed or deleted.

If you prefer to be explicit, `senc encrypt` and `senc decrypt`
do exactly the same thing.

### A word about typos

The password is asked once, as most tools do. But remember that there is no
recovery here. If you mistype the password while locking a file, that typo
becomes the password, and nobody can open the file again.

So when a file matters, ask for the check:

```bash
senc important.pdf --confirm   # asks twice and compares
```

This is not more or less secure. Typing a password twice into a hidden
prompt exposes nothing extra. It only protects you from your own keyboard.

## The password is never shown and never recorded

This matters more than the cipher, so it is worth being precise about it.

- **Nothing is echoed.** Terminal echo is switched off while you type, so the
  password does not appear on screen and is not left in your scrollback.
- **There is no `--password` option, on purpose.** A command line argument is
  written into your shell history file and is visible to every other user on
  the machine through the process list.
- **No environment variable is read.** Environment variables can be read out
  of `/proc` on Linux and are routinely captured by crash reporters.
- **Prompts go to the terminal, not to stdout.** So a password prompt can
  never end up inside a redirected or piped log file.
- **No input history.** The prompt does not use readline, so what you type is
  not added to any history buffer.
- **No terminal, no prompt.** If there is no real terminal, senc stops
  instead of falling back to reading your password in plain view.
- **Not in error messages.** No exception or message ever contains the
  password, so it cannot leak through a traceback or a log line.
- **Wiped after use.** The password buffer is overwritten once the key is
  derived. This is best effort, because Python copies strings where a library
  cannot reach them. Nothing is kept longer than needed.
- **Output files are created private,** readable only by you (mode 600).

For scripts and automated tests, pipe the password in. A pipe is used because
its contents are never stored in history, in the process list or in `/proc`:

```bash
printf '%s' "$PASSWORD" | senc encrypt report.pdf --password-stdin
```

Need a password that is actually strong?

```bash
senc newpassword
```

## Use it from Python

```python
import senc

senc.encrypt_file("report.pdf", password="my long passphrase")
senc.decrypt_file("report.pdf.senc", password="my long passphrase")
```

Both functions return the path they wrote. You can also pass your own output
path, and there is a bytes API for data that is already in memory:

```python
sealed = senc.encrypt_bytes(b"secret data", "my long passphrase")
plain = senc.decrypt_bytes(sealed, "my long passphrase")
```

## When the output file already exists

By default senc stops and changes nothing, because silently destroying a
file is the worst thing a tool can do. You choose what should happen instead.

```bash
senc encrypt report.pdf --overwrite   # replace report.pdf.senc
senc encrypt report.pdf --new         # keep it, write report.pdf-1.senc
```

`-f` is short for `--overwrite` and `-n` is short for `--new`.

```python
senc.encrypt_file("report.pdf", password=pw, if_exists="overwrite")
senc.encrypt_file("report.pdf", password=pw, if_exists="new")
```

| `if_exists`   | What happens                                            |
|---------------|---------------------------------------------------------|
| `"error"`     | Default. Raises `TargetExists` and writes nothing.      |
| `"overwrite"` | Replaces the existing file.                             |
| `"new"`       | Keeps it and numbers the new one: `-1`, then `-2`, and so on. |

The same applies when decrypting, so restoring `doc.txt.senc` while `doc.txt`
is still on disk gives you `doc-1.txt` rather than losing anything.

## How it works

1. A fresh 16 byte random salt is generated for every file.
2. Argon2id mixes the password with the salt and produces a 256 bit key.
   Argon2id is deliberately slow and uses a lot of memory, which makes mass
   password guessing expensive even on custom hardware.
3. The file is split into chunks. Each chunk is encrypted with AES-256-GCM,
   which hides the contents and also detects any change to them.
4. Each chunk is tied to the file header, to its own position, and to whether
   it is the last chunk. So nobody can weaken the settings, reorder the
   chunks, or cut the end off the file without decryption failing.

The settings used are stored in the file header, so a file encrypted today
will still open in future versions even if the default settings change.

### The file layout

```
bytes 0 to 7    magic "SENCFIL1"
byte  8         format version
byte  9         cipher id (1 = AES-256-GCM)
byte  10        kdf id (1 = Argon2id)
byte  11        Argon2 parallelism
bytes 12 to 15  Argon2 memory cost in KiB
bytes 16 to 19  Argon2 time cost
bytes 20 to 23  chunk size
bytes 24 to 39  salt
bytes 40 to 47  nonce prefix
then            one encrypted chunk after another, each with a 16 byte tag
```

## Does senc use SSL or TLS?

No. Not for encryption, not for anything. senc never opens a network
connection, so there is no handshake, no certificate and no protocol to
attack. News about SSL or TLS flaws does not apply to it.

What senc does use is the AES-256-GCM implementation inside OpenSSL, reached
through the Python `cryptography` library. That is worth separating clearly:

- **SSL and TLS** are protocols for protecting a connection between two
  machines. senc uses none of that code.
- **OpenSSL** is a library that implements both those protocols and the
  low-level ciphers. senc uses only the cipher.

The usual advice still applies: keep `cryptography` up to date, because the
cipher implementation lives inside it.

## Why nonce reuse cannot happen here

This is the one mistake that actually breaks AES-GCM in the field. Encrypt
two different things with the same key and the same nonce, and an attacker
can recover plaintext without ever attacking AES. So the format is built to
make it unreachable:

- Every file gets a **fresh random 16 byte salt**, so every file has a
  different key even with the same password.
- The nonce is an **8 byte random prefix plus a 4 byte chunk counter**, so
  within a file no two chunks can share a nonce.
- The chunk size has a **floor of 4 KiB**, so the counter cannot run out
  until a single file passes 16 TiB.
- There is also a **hard check on the counter**, which stops the whole
  operation rather than letting a nonce repeat.
- The chunk size has a **ceiling of 64 MiB**, far below the limit where
  GCM's own internal counter could wrap.

The test suite checks all of this, including that a tampered chunk size in
the header is refused.

## Key derivation profiles

The default is `max`. The others are there for machines with little memory.
The choice only affects how expensive password guessing is. It does not change
the cipher.

| Profile    | Memory  | Time cost | Roughly |
|------------|---------|-----------|---------|
| `max`      | 2 GiB   | 4         | 5 s     |
| `strong`   | 1 GiB   | 3         | 2 s     |
| `balanced` | 256 MiB | 3         | 0.5 s   |
| `light`    | 64 MiB  | 3         | 0.1 s   |

```bash
senc encrypt bigfile.iso --profile balanced
```

```python
senc.encrypt_file("bigfile.iso", password=pw, profile="balanced")
```

## Is this quantum proof?

Yes, and here is the actual reason.

First, one thing this is **not**. senc is not quantum cryptography. There is
no quantum computer and no quantum key distribution anywhere in it. It runs
on an ordinary machine. What it is, is encryption chosen so that a quantum
computer gains nothing useful against it. That is a different claim, and it
is the one that can be proved.

Quantum computers break RSA and elliptic curve cryptography because Shor's
algorithm solves the maths those schemes rest on. senc uses neither.
There is no factoring and no discrete logarithm anywhere in it.

The only quantum attack that applies is Grover's algorithm, which searches a
key space in about the square root of the time. Against a 256 bit key that
leaves roughly 2^128 steps. At one step per nanosecond, which is far faster
than any error corrected quantum computer will manage, that is about 800
billion times the current age of the universe.

Grover also parallelises badly. Running it on N machines gives a speedup of
only the square root of N, not N. So a million quantum computers buy a
factor of a thousand against a number that is already 10^38. It is not close.

Landauer's limit says the same thing from physics. Every irreversible bit
operation costs at least kT ln 2 joules. Searching a 256 bit space needs more
energy than the Sun will ever produce.

## The honest part

**The cipher is not the weak link. Your password is.**

All of the above assumes the attacker has to search the full 256 bit key
space. If your password is `Krishna@1234` they search that instead, and they
win in seconds. Argon2id multiplies their cost by a large constant, but a
constant does not save a weak password.

So if you want the guarantee above, use `senc newpassword`, which gives
you 256 bits of real randomness. A long passphrase of many unrelated words
also works well.

Two more limits worth knowing:

- This protects a file at rest. It does nothing about a keylogger, malware on
  your machine, or somebody simply asking you for the password.
- If you lose the password, the file is gone. There is no recovery, no reset
  and no back door. That is what makes it work.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

The suite covers round trips on text and binary files of several types,
empty files, files larger than one chunk, wrong passwords, single bit
tampering, header downgrade attempts, truncated files, and the rule that the
same file never encrypts to the same bytes twice.

## Credits

Built by **Shlok** and **Resonance**.

Contact: resonance@nirvanatechnologies.in

senc does not invent its own cryptography. It stands on two well reviewed
building blocks and joins them carefully:

- **Argon2id**, the winner of the Password Hashing Competition, specified in
  RFC 9106, used through the `argon2-cffi` library.
- **AES-256-GCM**, used through the `cryptography` library, which is built on
  OpenSSL.

Inventing a new cipher is how projects get broken. Assembling reviewed
primitives correctly is how they stay safe.

## License

MIT. You may use, change, sell and bundle this, including in closed source
work. The only condition is that the copyright notice and licence text stay
with it. See the LICENSE file.
