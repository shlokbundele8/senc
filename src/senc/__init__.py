"""senc: password based file encryption that is simple and very strong.

    import senc

    senc.encrypt_file("report.pdf", password="my long passphrase")
    senc.decrypt_file("report.pdf.senc", password="my long passphrase")

Argon2id turns the password into a 256 bit key. AES-256-GCM encrypts the
file and detects any change to it. Any file type works, because the file is
treated as raw bytes.

Built by Shlok and Resonance. Contact resonance@nirvanatechnologies.in
Released under the MIT licence.
"""

from .core import (
    PROFILES,
    CorruptFile,
    NotSencFile,
    SencError,
    TargetExists,
    WrongPassword,
    decrypt_bytes,
    decrypt_file,
    encrypt_bytes,
    encrypt_file,
)
from .keys import generate_password, strength_bits

__version__ = "1.0.0"
__author__ = "Shlok and Resonance"
__email__ = "resonance@nirvanatechnologies.in"
__license__ = "MIT"

__all__ = [
    "encrypt_file",
    "decrypt_file",
    "encrypt_bytes",
    "decrypt_bytes",
    "generate_password",
    "strength_bits",
    "PROFILES",
    "SencError",
    "WrongPassword",
    "CorruptFile",
    "NotSencFile",
    "TargetExists",
    "__version__",
    "__author__",
    "__license__",
]
