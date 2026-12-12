"""Password based file encryption.

The design in one paragraph:

A random salt is mixed with the password and run through Argon2id to get a
256 bit key. The file is then split into chunks and each chunk is encrypted
with AES-256-GCM, which both hides the data and detects tampering. Every
chunk is bound to the file header, to its own position in the file, and to
whether it is the final chunk. That means nobody can change the settings,
reorder the chunks, or cut the end off the file without decryption failing.
"""

from __future__ import annotations

import os
import struct
import tempfile
from pathlib import Path

from argon2.exceptions import HashingError
from argon2.low_level import Type as _Argon2Type
from argon2.low_level import hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

__all__ = [
    "encrypt_file",
    "decrypt_file",
    "encrypt_bytes",
    "decrypt_bytes",
    "PROFILES",
    "SencError",
    "WrongPassword",
    "CorruptFile",
    "NotSencFile",
    "TargetExists",
]


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

class SencError(Exception):
    """Base class for every error this library raises."""


class WrongPassword(SencError):
    """The password did not open the file."""


class CorruptFile(SencError):
    """The file was changed, damaged or cut short after it was encrypted."""


class NotSencFile(SencError):
    """The file was not produced by this library."""


class TargetExists(SencError):
    """The output file already exists and no mode was given to handle it."""

    def __init__(self, path):
        self.path = path
        super().__init__(f"{path} already exists.")


# ---------------------------------------------------------------------------
# Format constants
# ---------------------------------------------------------------------------

MAGIC = b"SENCFIL1"
FORMAT_VERSION = 1

CIPHER_AES_256_GCM = 1
KDF_ARGON2ID = 1

KEY_SIZE = 32          # 256 bit key
SALT_SIZE = 16
TAG_SIZE = 16
NONCE_PREFIX_SIZE = 8  # the other 4 bytes of the nonce are the chunk counter
DEFAULT_CHUNK_SIZE = 1024 * 1024

# The chunk counter is 4 bytes, so a key must never encrypt more than 2^32
# chunks or a nonce would repeat, and a repeated nonce destroys GCM. A floor
# on the chunk size makes that impossible to reach: at 4 KiB per chunk the
# counter only runs out after 16 TiB in a single file. Each chunk is also far
# below the 64 GiB per call limit of GCM, so the counter inside GCM itself
# cannot wrap either.
MIN_CHUNK_SIZE = 4096
MAX_CHUNK_SIZE = 64 * 1024 * 1024
MAX_CHUNKS = 2 ** 32

HEADER_LAYOUT = ">8sBBBBIII16s8s"
HEADER_SIZE = struct.calcsize(HEADER_LAYOUT)  # 48 bytes

# Argon2id settings. Memory is in KiB. Bigger memory is the main defence
# against an attacker with custom hardware, because memory is the one thing
# they cannot make cheap.
PROFILES = {
    "max": {"memory_kib": 2 * 1024 * 1024, "time_cost": 4, "parallelism": 4},
    "strong": {"memory_kib": 1024 * 1024, "time_cost": 3, "parallelism": 4},
    "balanced": {"memory_kib": 256 * 1024, "time_cost": 3, "parallelism": 4},
    "light": {"memory_kib": 64 * 1024, "time_cost": 3, "parallelism": 4},
}

DEFAULT_PROFILE = "max"


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _wipe(buffer):
    """Overwrite a bytearray in place so the password does not linger in RAM.

    This is best effort. Python copies strings freely and does not let us
    reach those copies, so the only honest claim is that we do not keep the
    password around any longer than we need it. Real protection against an
    attacker reading your memory needs a locked down machine, not a library.
    """
    for i in range(len(buffer)):
        buffer[i] = 0


def _derive_key(password, salt, memory_kib, time_cost, parallelism):
    """Turn a password into a 256 bit key using Argon2id."""
    if isinstance(password, str):
        password = password.encode("utf-8")
    if not password:
        raise SencError("The password must not be empty.")
    scratch = bytearray(password)
    try:
        return hash_secret_raw(
            secret=bytes(scratch),
            salt=salt,
            time_cost=time_cost,
            memory_cost=memory_kib,
            parallelism=parallelism,
            hash_len=KEY_SIZE,
            type=_Argon2Type.ID,
            version=19,
        )
    except MemoryError as exc:
        raise SencError(
            f"Not enough free memory to use {memory_kib // 1024} MiB for key "
            f"derivation. Choose a smaller profile, for example "
            f"profile='balanced'."
        ) from exc
    except HashingError as exc:
        raise SencError(f"Key derivation failed: {exc}") from exc
    finally:
        _wipe(scratch)


def _build_header(memory_kib, time_cost, parallelism, chunk_size, salt, nonce_prefix):
    return struct.pack(
        HEADER_LAYOUT,
        MAGIC,
        FORMAT_VERSION,
        CIPHER_AES_256_GCM,
        KDF_ARGON2ID,
        parallelism,
        memory_kib,
        time_cost,
        chunk_size,
        salt,
        nonce_prefix,
    )


def _parse_header(header):
    if len(header) < HEADER_SIZE:
        raise NotSencFile("The file is too short to be a senc file.")

    (magic, version, cipher_id, kdf_id, parallelism,
     memory_kib, time_cost, chunk_size, salt, nonce_prefix) = struct.unpack(
        HEADER_LAYOUT, header[:HEADER_SIZE]
    )

    if magic != MAGIC:
        raise NotSencFile("The file was not created by senc.")
    if version != FORMAT_VERSION:
        raise NotSencFile(
            f"This file uses format version {version}, but this version of "
            f"senc only understands version {FORMAT_VERSION}."
        )
    if cipher_id != CIPHER_AES_256_GCM or kdf_id != KDF_ARGON2ID:
        raise NotSencFile("The file uses algorithms this version cannot read.")
    if not MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE:
        raise CorruptFile("The chunk size in the header is not sensible.")

    return {
        "parallelism": parallelism,
        "memory_kib": memory_kib,
        "time_cost": time_cost,
        "chunk_size": chunk_size,
        "salt": salt,
        "nonce_prefix": nonce_prefix,
    }


def _nonce(nonce_prefix, counter):
    # A second belt beside the chunk size floor. If this ever triggers we stop
    # rather than quietly reuse a nonce.
    if counter >= MAX_CHUNKS:
        raise SencError(
            "This file needs more chunks than the format allows. "
            "Use a larger chunk_size."
        )
    return nonce_prefix + struct.pack(">I", counter)


def _aad(header, counter, is_last):
    # Signing the header stops an attacker lowering the Argon2 settings.
    # Signing the counter stops chunks being reordered or dropped, and the
    # final flag stops the end of the file being cut off.
    return header + struct.pack(">I?", counter, is_last)


def _read_chunks(stream, chunk_size):
    """Yield (data, is_last) pairs, reading one chunk ahead to spot the end."""
    current = stream.read(chunk_size)
    while True:
        following = stream.read(chunk_size)
        if not following:
            yield current, True
            return
        yield current, False
        current = following


def _resolve_target(target_path, if_exists):
    """Decide what to do when the output file is already there.

    "error"     stop and change nothing. This is the default, because
                silently destroying a file is the worst thing a tool can do.
    "overwrite" replace the existing file.
    "new"       keep the existing file and write to the next free name, so
                report.pdf.senc becomes report.pdf-1.senc, then -2 and so on.
    """
    if if_exists not in ("error", "overwrite", "new"):
        raise SencError(
            f"if_exists must be 'error', 'overwrite' or 'new', "
            f"not {if_exists!r}."
        )

    if not target_path.exists():
        return target_path
    if if_exists == "overwrite":
        return target_path
    if if_exists == "error":
        raise TargetExists(target_path)

    stem, suffix = target_path.stem, target_path.suffix
    for number in range(1, 10_000):
        candidate = target_path.with_name(f"{stem}-{number}{suffix}")
        if not candidate.exists():
            return candidate
    raise SencError(f"Could not find a free name next to {target_path}.")


# Half the counter space, so even a wrong size estimate leaves huge headroom.
SAFE_CHUNKS = MAX_CHUNKS // 2


def _auto_chunk_size(file_size):
    """Choose a chunk size that can hold the whole file, whatever its size.

    The chunk counter is 4 bytes, so a fixed chunk size would put a ceiling on
    how large a file can be. Instead the chunk size grows with the file, which
    means the user never has to think about it. At the 64 MiB ceiling a single
    file could reach 256 PiB, which is past what any filesystem offers.
    """
    size = max(int(file_size), 0)
    chunk = DEFAULT_CHUNK_SIZE
    while chunk < MAX_CHUNK_SIZE and size > chunk * SAFE_CHUNKS:
        chunk *= 2
    return chunk


def _check_chunk_size(chunk_size):
    if not MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE:
        raise SencError(
            f"chunk_size must be between {MIN_CHUNK_SIZE} and "
            f"{MAX_CHUNK_SIZE} bytes."
        )
    return int(chunk_size)


def _resolve_profile(profile, memory_kib, time_cost, parallelism):
    if profile not in PROFILES:
        raise SencError(
            f"Unknown profile {profile!r}. Choose one of: "
            f"{', '.join(PROFILES)}."
        )
    settings = dict(PROFILES[profile])
    if memory_kib is not None:
        settings["memory_kib"] = int(memory_kib)
    if time_cost is not None:
        settings["time_cost"] = int(time_cost)
    if parallelism is not None:
        settings["parallelism"] = int(parallelism)

    if settings["memory_kib"] < 8:
        raise SencError("memory_kib must be at least 8.")
    if settings["time_cost"] < 1:
        raise SencError("time_cost must be at least 1.")
    if not 1 <= settings["parallelism"] <= 255:
        raise SencError("parallelism must be between 1 and 255.")
    return settings


# ---------------------------------------------------------------------------
# Streaming core
# ---------------------------------------------------------------------------

def _encrypt_stream(source, target, password, settings, chunk_size, progress=None):
    salt = os.urandom(SALT_SIZE)
    nonce_prefix = os.urandom(NONCE_PREFIX_SIZE)
    header = _build_header(
        settings["memory_kib"],
        settings["time_cost"],
        settings["parallelism"],
        chunk_size,
        salt,
        nonce_prefix,
    )

    key = _derive_key(password, salt, **settings)
    cipher = AESGCM(key)

    target.write(header)
    written = 0
    for counter, (plain, is_last) in enumerate(_read_chunks(source, chunk_size)):
        target.write(cipher.encrypt(
            _nonce(nonce_prefix, counter), plain, _aad(header, counter, is_last)
        ))
        written += len(plain)
        if progress is not None:
            progress(written)


def _decrypt_stream(source, target, password, progress=None):
    header = source.read(HEADER_SIZE)
    settings = _parse_header(header)
    chunk_size = settings.pop("chunk_size")
    salt = settings.pop("salt")
    nonce_prefix = settings.pop("nonce_prefix")

    key = _derive_key(password, salt, **settings)
    cipher = AESGCM(key)

    sealed_size = chunk_size + TAG_SIZE
    written = 0
    first = True
    for counter, (sealed, is_last) in enumerate(_read_chunks(source, sealed_size)):
        if len(sealed) < TAG_SIZE:
            raise CorruptFile("The file ends in the middle of a chunk.")
        try:
            plain = cipher.decrypt(
                _nonce(nonce_prefix, counter), sealed, _aad(header, counter, is_last)
            )
        except InvalidTag as exc:
            # On the very first chunk a bad tag nearly always means a bad
            # password. Later on it means the file itself was altered.
            if first:
                raise WrongPassword(
                    "Wrong password, or this file has been altered."
                ) from exc
            raise CorruptFile(
                f"The file has been altered or damaged (chunk {counter})."
            ) from exc
        target.write(plain)
        written += len(plain)
        first = False
        if progress is not None:
            progress(written)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def encrypt_file(
    source_path,
    target_path=None,
    password=None,
    *,
    profile=DEFAULT_PROFILE,
    memory_kib=None,
    time_cost=None,
    parallelism=None,
    chunk_size=None,
    if_exists="error",
    overwrite=None,
    progress=None,
):
    """Encrypt any file and return the path of the encrypted copy.

    Works on any file type, because the contents are treated as raw bytes.
    The extension means nothing to senc. Works on any size too: the chunk
    size is chosen from the file size, and the file is streamed, so memory
    use does not grow with it. The original file is never changed or deleted.

    if_exists decides what happens when the output file already exists:
    "error" (the default), "overwrite", or "new" for a numbered copy.
    """
    if password is None:
        raise SencError("A password is required.")

    source_path = Path(source_path)
    if not source_path.is_file():
        raise SencError(f"No such file: {source_path}")

    if target_path is None:
        target_path = source_path.with_name(source_path.name + ".senc")
    if overwrite is not None:
        if_exists = "overwrite" if overwrite else "error"
    target_path = _resolve_target(Path(target_path), if_exists)

    if chunk_size is None:
        chunk_size = _auto_chunk_size(source_path.stat().st_size)
    chunk_size = _check_chunk_size(chunk_size)
    settings = _resolve_profile(profile, memory_kib, time_cost, parallelism)
    _write_safely(
        target_path,
        lambda out: _run_on_file(source_path, out, password, settings, chunk_size, progress),
    )
    return target_path


def _run_on_file(source_path, out, password, settings, chunk_size, progress):
    with open(source_path, "rb") as src:
        _encrypt_stream(src, out, password, settings, chunk_size, progress)


def decrypt_file(
    source_path,
    target_path=None,
    password=None,
    *,
    if_exists="error",
    overwrite=None,
    progress=None,
):
    """Decrypt a file made by encrypt_file and return the restored path.

    If the password is wrong, or a single byte of the file has been changed,
    this raises an error instead of handing back damaged data. Nothing is
    written to the final location until the whole file has been verified.

    if_exists decides what happens when the output file already exists:
    "error" (the default), "overwrite", or "new" for a numbered copy.
    """
    if password is None:
        raise SencError("A password is required.")

    source_path = Path(source_path)
    if not source_path.is_file():
        raise SencError(f"No such file: {source_path}")

    if target_path is None:
        if source_path.suffix == ".senc":
            target_path = source_path.with_suffix("")
        else:
            target_path = source_path.with_name(source_path.name + ".decrypted")
    if overwrite is not None:
        if_exists = "overwrite" if overwrite else "error"
    target_path = _resolve_target(Path(target_path), if_exists)

    def work(out):
        with open(source_path, "rb") as src:
            _decrypt_stream(src, out, password, progress)

    _write_safely(target_path, work)
    return target_path


def _write_safely(target_path, work):
    """Write through a temporary file so a failure leaves no half made file."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    handle, temp_name = tempfile.mkstemp(
        dir=str(target_path.parent), prefix=".senc-", suffix=".part"
    )
    temp_path = Path(temp_name)
    try:
        with os.fdopen(handle, "wb") as out:
            work(out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp_path, target_path)
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise


def encrypt_bytes(
    data,
    password,
    *,
    profile=DEFAULT_PROFILE,
    memory_kib=None,
    time_cost=None,
    parallelism=None,
    chunk_size=None,
):
    """Encrypt bytes in memory and return the encrypted bytes."""
    import io

    if chunk_size is None:
        chunk_size = _auto_chunk_size(len(data))
    chunk_size = _check_chunk_size(chunk_size)
    settings = _resolve_profile(profile, memory_kib, time_cost, parallelism)
    out = io.BytesIO()
    _encrypt_stream(io.BytesIO(data), out, password, settings, chunk_size)
    return out.getvalue()


def decrypt_bytes(data, password):
    """Decrypt bytes produced by encrypt_bytes and return the original bytes."""
    import io

    out = io.BytesIO()
    _decrypt_stream(io.BytesIO(data), out, password)
    return out.getvalue()
