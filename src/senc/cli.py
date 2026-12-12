"""Command line interface.

The simple way, where the file name says what to do:

    senc secret.pdf        locks it, making secret.pdf.senc
    senc secret.pdf.senc    unlocks it, bringing back secret.pdf

The explicit way, which does exactly the same thing:

    senc encrypt secret.pdf
    senc decrypt secret.pdf.senc
    senc newpassword
"""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from . import __version__
from .core import (
    DEFAULT_PROFILE,
    PROFILES,
    SencError,
    TargetExists,
    decrypt_file,
    encrypt_file,
)
from .keys import generate_password, strength_bits
from .progress import Progress, human_bytes


MAX_TRIES = 3


def _ask_password(confirm):
    """Read a password from the terminal without it being shown or recorded.

    Nothing is echoed, because getpass turns off terminal echo while you
    type. Nothing is recorded either:

    - There is no --password option. A command line argument goes into your
      shell history file and is visible to every other user on the machine
      through the process list.
    - No environment variable is read. Environment variables can be read out
      of /proc on Linux and are often captured by crash reporters.
    - The prompts are written to the terminal, not to stdout, so a password
      prompt never ends up inside a redirected or piped log file.
    - getpass does not use readline, so what you type is not added to any
      input history.
    """
    # Without a real terminal, getpass cannot switch echo off and falls back
    # to reading stdin in plain view. Refuse rather than quietly show the
    # password on screen.
    if not sys.stdin.isatty():
        raise SencError(
            "There is no terminal to type a password into safely. "
            "Pipe it in instead, for example: "
            "printf '%s' \"$PASSWORD\" | senc encrypt file --password-stdin"
        )

    for attempt in range(MAX_TRIES):
        password = getpass.getpass("Password: ")
        if not password:
            print("The password must not be empty.", file=sys.stderr)
            continue
        if not confirm:
            return password

        again = getpass.getpass("Confirm password: ")
        if password == again:
            return password

        remaining = MAX_TRIES - attempt - 1
        if remaining:
            print(f"The two passwords did not match. "
                  f"{remaining} attempt(s) left.", file=sys.stderr)

    raise SencError("Could not read a password. Nothing was written.")


def _read_password_from_stdin():
    """Read a password from a pipe, for scripts and automated tests.

    A pipe is used instead of an argument or an environment variable because
    its contents are never stored anywhere: not in shell history, not in the
    process list, and not in /proc.
    """
    line = sys.stdin.readline()
    if not line:
        raise SencError("No password was received on standard input.")
    return line.rstrip("\n").rstrip("\r")


def _add_exists_flags(parser):
    """What to do when the output file is already there."""
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--overwrite", "-f",
        dest="if_exists", action="store_const", const="overwrite",
        help="replace the output file if it already exists",
    )
    group.add_argument(
        "--new", "-n",
        dest="if_exists", action="store_const", const="new",
        help="keep the existing file and write a numbered copy instead",
    )
    parser.set_defaults(if_exists="error")


def _add_password_flag(parser):
    parser.add_argument(
        "--password-stdin",
        action="store_true",
        help="read the password from a pipe instead of prompting, for scripts",
    )


def _build_parser():
    parser = argparse.ArgumentParser(
        prog="senc",
        description="Lock and unlock any file with a password. "
                    "Just name the file: senc myfile.pdf",
    )
    parser.add_argument("--version", action="version", version=f"senc {__version__}")
    sub = parser.add_subparsers(dest="command", required=True,
                               metavar="encrypt | decrypt | newpassword")

    enc = sub.add_parser("encrypt", help="encrypt a file")
    enc.add_argument("source", help="the file to encrypt")
    enc.add_argument("-o", "--output", help="where to write the encrypted file")
    enc.add_argument(
        "--profile",
        choices=sorted(PROFILES),
        default=DEFAULT_PROFILE,
        help=f"how hard the key derivation should be (default: {DEFAULT_PROFILE})",
    )
    _add_exists_flags(enc)
    _add_password_flag(enc)
    enc.add_argument(
        "--confirm",
        action="store_true",
        help="ask for the password twice, to catch a typo",
    )
    enc.add_argument("-q", "--quiet", action="store_true", help="print nothing on success")

    dec = sub.add_parser("decrypt", help="decrypt a file")
    dec.add_argument("source", help="the .senc file to decrypt")
    dec.add_argument("-o", "--output", help="where to write the restored file")
    _add_exists_flags(dec)
    _add_password_flag(dec)
    dec.add_argument("-q", "--quiet", action="store_true", help="print nothing on success")

    new = sub.add_parser("newpassword", help="generate a very strong password")
    new.add_argument("--bits", type=int, default=256, help="entropy in bits (default: 256)")

    return parser


COMMANDS = ("encrypt", "decrypt", "newpassword")


def _guess_command(argv):
    """Let the user just name a file and work out what they meant.

        senc report.pdf       encrypts, because it is a normal file
        senc report.pdf.senc   decrypts, because .senc is our own format

    Typing "encrypt" or "decrypt" still works and always wins.
    """
    if not argv:
        return argv
    first = argv[0]
    if first in COMMANDS or first.startswith("-"):
        return argv
    command = "decrypt" if first.endswith(".senc") else "encrypt"
    return [command] + list(argv)


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    parser = _build_parser()
    args = parser.parse_args(_guess_command(argv))

    try:
        if args.command == "newpassword":
            password = generate_password(args.bits)
            print(password)
            print(f"\n{strength_bits(password):.0f} bits of entropy. "
                  f"Store it somewhere safe. If you lose it the file is gone "
                  f"for good, and that is the point.", file=sys.stderr)
            return 0

        if args.password_stdin:
            password = _read_password_from_stdin()
        else:
            password = _ask_password(confirm=getattr(args, "confirm", False))

        source = Path(args.source)
        encrypting = args.command == "encrypt"
        size = source.stat().st_size if source.is_file() else 0

        with Progress(
            total=size if encrypting else 0, enabled=not args.quiet
        ) as bar:
            if encrypting:
                memory = PROFILES[args.profile]["memory_kib"] // 1024
                bar.start_spinner(
                    f"Deriving key from your password, {memory} MiB of memory"
                )
                out = encrypt_file(
                    source,
                    args.output,
                    password,
                    profile=args.profile,
                    if_exists=args.if_exists,
                    progress=bar.update,
                )
                verb = "Locked"
            else:
                bar.start_spinner("Deriving key from your password")
                out = decrypt_file(
                    source,
                    args.output,
                    password,
                    if_exists=args.if_exists,
                    progress=bar.update,
                )
                verb = "Unlocked"

            if args.quiet:
                bar.finish()
            else:
                bar.finish(f" {verb} {human_bytes(out.stat().st_size)} -> {out}")

        if not args.quiet and encrypting and not args.confirm:
            print("  Remember the password exactly. There is no way to "
                  "recover the file without it.", file=sys.stderr)
        return 0

    except TargetExists as exc:
        print(f"\nsenc: {exc} Use --overwrite to replace it, "
              f"or --new to write a numbered copy.", file=sys.stderr)
        return 1
    except SencError as exc:
        print(f"\nsenc: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nsenc: cancelled.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
