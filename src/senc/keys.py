"""Making passwords that are actually strong enough.

AES-256 cannot be brute forced by any machine the laws of physics allow.
But that only holds if the attacker has to search the whole 256 bit space.
If the password is "Krishna@1234" they search that instead, and they win.
So the strength of the whole system is the strength of the password, which
is why this module exists.
"""

from __future__ import annotations

import math
import secrets

__all__ = ["generate_password", "strength_bits", "ALPHABET"]

# 32 characters, so each one carries exactly 5 bits. The easily confused
# characters 0, 1, I, L, O and U are left out so the password can be copied
# by hand without mistakes.
ALPHABET = "23456789ABCDEFGHJKMNPQRSTVWXYZ#@"

_BITS_PER_CHAR = math.log2(len(ALPHABET))  # exactly 5.0


def generate_password(bits=256, group=4):
    """Return a random password carrying at least `bits` bits of entropy.

    The default of 256 bits matches the key size, so the password is no
    longer the weak link. Groups are separated by dashes to make the
    password readable; the dashes add no entropy and are not secret.
    """
    if bits < 8:
        raise ValueError("bits must be at least 8.")

    count = math.ceil(bits / _BITS_PER_CHAR)
    chars = [secrets.choice(ALPHABET) for _ in range(count)]
    if group and group > 0:
        pieces = ["".join(chars[i:i + group]) for i in range(0, count, group)]
        return "-".join(pieces)
    return "".join(chars)


def strength_bits(password):
    """Entropy of a password that generate_password produced, in bits.

    This is only meaningful for generated passwords, where we know every
    character was chosen at random. There is no honest way to measure the
    entropy of a password a person invented, because the number depends on
    how the attacker guesses, not on the text itself.
    """
    usable = [c for c in password if c in ALPHABET]
    return len(usable) * _BITS_PER_CHAR
