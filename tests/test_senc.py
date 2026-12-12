"""Tests. The light profile is used so the suite runs quickly."""

import os

import pytest

import senc
from senc.core import HEADER_SIZE

FAST = {"profile": "light"}
PASSWORD = "a test passphrase that is quite long"


def test_round_trip_small_file(tmp_path):
    original = tmp_path / "notes.txt"
    original.write_text("hello world")

    sealed = senc.encrypt_file(original, password=PASSWORD, **FAST)
    assert sealed.name == "notes.txt.senc"

    original.unlink()
    restored = senc.decrypt_file(sealed, password=PASSWORD)
    assert restored.read_text() == "hello world"


@pytest.mark.parametrize("name", ["photo.jpg", "song.mp3", "data.xlsx", "archive.zip", "noextension"])
def test_any_extension_and_binary_content(tmp_path, name):
    original = tmp_path / name
    payload = os.urandom(200_000)
    original.write_bytes(payload)

    sealed = senc.encrypt_file(original, password=PASSWORD, **FAST)
    restored = senc.decrypt_file(sealed, tmp_path / "out.bin", password=PASSWORD)
    assert restored.read_bytes() == payload


def test_empty_file(tmp_path):
    original = tmp_path / "empty.dat"
    original.write_bytes(b"")

    sealed = senc.encrypt_file(original, password=PASSWORD, **FAST)
    restored = senc.decrypt_file(sealed, tmp_path / "back.dat", password=PASSWORD)
    assert restored.read_bytes() == b""


def test_file_larger_than_one_chunk(tmp_path):
    original = tmp_path / "big.bin"
    payload = os.urandom(300_000)
    original.write_bytes(payload)

    sealed = senc.encrypt_file(
        original, password=PASSWORD, chunk_size=64 * 1024, **FAST
    )
    restored = senc.decrypt_file(sealed, tmp_path / "big.out", password=PASSWORD)
    assert restored.read_bytes() == payload


def test_wrong_password_is_rejected(tmp_path):
    original = tmp_path / "secret.txt"
    original.write_text("top secret")
    sealed = senc.encrypt_file(original, password=PASSWORD, **FAST)

    with pytest.raises(senc.WrongPassword):
        senc.decrypt_file(sealed, tmp_path / "nope.txt", password="wrong password")

    # A failed attempt must not leave a partial file behind.
    assert not (tmp_path / "nope.txt").exists()


def test_tampering_is_detected(tmp_path):
    original = tmp_path / "deed.txt"
    original.write_text("pay alice 100 rupees")
    sealed = senc.encrypt_file(original, password=PASSWORD, **FAST)

    raw = bytearray(sealed.read_bytes())
    raw[HEADER_SIZE + 5] ^= 0x01  # flip one bit of the ciphertext
    sealed.write_bytes(bytes(raw))

    with pytest.raises(senc.SencError):
        senc.decrypt_file(sealed, tmp_path / "out.txt", password=PASSWORD)


def test_header_downgrade_is_detected(tmp_path):
    """Lowering the Argon2 settings in the header must not be accepted."""
    original = tmp_path / "x.txt"
    original.write_text("data")
    sealed = senc.encrypt_file(original, password=PASSWORD, **FAST)

    raw = bytearray(sealed.read_bytes())
    raw[12:16] = (8 * 1024).to_bytes(4, "big")  # a valid but much weaker setting
    sealed.write_bytes(bytes(raw))

    # The header is signed, so the change makes the whole file refuse to open.
    with pytest.raises(senc.SencError):
        senc.decrypt_file(sealed, tmp_path / "x.out", password=PASSWORD)


def test_truncation_is_detected(tmp_path):
    original = tmp_path / "long.bin"
    original.write_bytes(os.urandom(100_000))
    sealed = senc.encrypt_file(
        original, password=PASSWORD, chunk_size=16 * 1024, **FAST
    )

    raw = sealed.read_bytes()
    sealed.write_bytes(raw[: len(raw) - (16 * 1024 + 16)])  # drop the last chunk

    with pytest.raises(senc.SencError):
        senc.decrypt_file(sealed, tmp_path / "long.out", password=PASSWORD)


def test_not_a_senc_file(tmp_path):
    junk = tmp_path / "random.bin"
    junk.write_bytes(os.urandom(500))

    with pytest.raises(senc.NotSencFile):
        senc.decrypt_file(junk, tmp_path / "out", password=PASSWORD)


def test_same_file_encrypts_differently_each_time(tmp_path):
    original = tmp_path / "same.txt"
    original.write_text("identical content")

    a = senc.encrypt_file(original, tmp_path / "a.senc", PASSWORD, **FAST)
    b = senc.encrypt_file(original, tmp_path / "b.senc", PASSWORD, **FAST)
    assert a.read_bytes() != b.read_bytes()


def test_bytes_api():
    sealed = senc.encrypt_bytes(b"in memory", PASSWORD, **FAST)
    assert senc.decrypt_bytes(sealed, PASSWORD) == b"in memory"


def test_original_file_is_untouched(tmp_path):
    original = tmp_path / "keep.txt"
    original.write_text("still here")
    senc.encrypt_file(original, password=PASSWORD, **FAST)
    assert original.read_text() == "still here"


def test_will_not_overwrite_without_permission(tmp_path):
    original = tmp_path / "a.txt"
    original.write_text("one")
    (tmp_path / "a.txt.senc").write_text("do not lose me")

    with pytest.raises(senc.SencError):
        senc.encrypt_file(original, password=PASSWORD, **FAST)

    # The existing file must still be intact after the refusal.
    assert (tmp_path / "a.txt.senc").read_text() == "do not lose me"


def test_if_exists_overwrite(tmp_path):
    original = tmp_path / "a.txt"
    original.write_text("one")
    existing = tmp_path / "a.txt.senc"
    existing.write_text("old content")

    out = senc.encrypt_file(
        original, password=PASSWORD, if_exists="overwrite", **FAST
    )
    assert out == existing
    assert existing.read_bytes() != b"old content"


def test_if_exists_new_makes_numbered_copies(tmp_path):
    original = tmp_path / "a.txt"
    original.write_text("one")

    first = senc.encrypt_file(original, password=PASSWORD, **FAST)
    assert first.name == "a.txt.senc"

    second = senc.encrypt_file(
        original, password=PASSWORD, if_exists="new", **FAST
    )
    third = senc.encrypt_file(
        original, password=PASSWORD, if_exists="new", **FAST
    )
    assert second.name == "a.txt-1.senc"
    assert third.name == "a.txt-2.senc"
    assert first.exists() and second.exists() and third.exists()


def test_if_exists_new_on_decrypt(tmp_path):
    original = tmp_path / "doc.txt"
    original.write_text("the real contents")
    sealed = senc.encrypt_file(original, password=PASSWORD, **FAST)

    # doc.txt is still there, so decrypting must not clobber it.
    restored = senc.decrypt_file(sealed, password=PASSWORD, if_exists="new")
    assert restored.name == "doc-1.txt"
    assert restored.read_text() == "the real contents"
    assert original.read_text() == "the real contents"


def test_bad_if_exists_value(tmp_path):
    original = tmp_path / "a.txt"
    original.write_text("one")
    senc.encrypt_file(original, password=PASSWORD, **FAST)

    with pytest.raises(senc.SencError):
        senc.encrypt_file(original, password=PASSWORD, if_exists="maybe", **FAST)


def test_legacy_overwrite_argument_still_works(tmp_path):
    original = tmp_path / "a.txt"
    original.write_text("one")
    senc.encrypt_file(original, password=PASSWORD, **FAST)
    senc.encrypt_file(original, password=PASSWORD, overwrite=True, **FAST)


def test_generated_password_entropy():
    password = senc.generate_password(256)
    assert senc.strength_bits(password) >= 256
    assert senc.generate_password() != senc.generate_password()


def test_empty_password_refused(tmp_path):
    original = tmp_path / "a.txt"
    original.write_text("x")
    with pytest.raises(senc.SencError):
        senc.encrypt_file(original, password="", **FAST)


# ---------------------------------------------------------------------------
# Command line behaviour
# ---------------------------------------------------------------------------

def test_guess_command_from_file_name():
    from senc.cli import _guess_command

    assert _guess_command(["notes.txt"]) == ["encrypt", "notes.txt"]
    assert _guess_command(["notes.txt.senc"]) == ["decrypt", "notes.txt.senc"]

    # an explicit command is left exactly as it was
    assert _guess_command(["encrypt", "a.senc"]) == ["encrypt", "a.senc"]
    assert _guess_command(["decrypt", "a.senc"]) == ["decrypt", "a.senc"]
    assert _guess_command(["newpassword"]) == ["newpassword"]
    assert _guess_command(["--version"]) == ["--version"]
    assert _guess_command([]) == []


def test_cli_round_trip_with_piped_password(tmp_path, monkeypatch, capsys):
    import io
    from senc.cli import main

    original = tmp_path / "cli.txt"
    original.write_text("command line test")

    monkeypatch.setattr("sys.stdin", io.StringIO("pipe-password\n"))
    assert main(["encrypt", str(original), "--profile", "light",
                 "--password-stdin", "-q"]) == 0
    sealed = tmp_path / "cli.txt.senc"
    assert sealed.is_file()

    original.unlink()
    monkeypatch.setattr("sys.stdin", io.StringIO("pipe-password\n"))
    assert main(["decrypt", str(sealed), "--password-stdin", "-q"]) == 0
    assert original.read_text() == "command line test"


def test_cli_wrong_password_exits_with_error(tmp_path, monkeypatch):
    import io
    from senc.cli import main

    original = tmp_path / "x.txt"
    original.write_text("data")
    monkeypatch.setattr("sys.stdin", io.StringIO("right\n"))
    main(["encrypt", str(original), "--profile", "light", "--password-stdin", "-q"])

    monkeypatch.setattr("sys.stdin", io.StringIO("wrong\n"))
    code = main(["decrypt", str(tmp_path / "x.txt.senc"), "-o",
                 str(tmp_path / "out.txt"), "--password-stdin", "-q"])
    assert code == 1
    assert not (tmp_path / "out.txt").exists()


# ---------------------------------------------------------------------------
# Nonce safety. A repeated nonce under one key destroys AES-GCM, so the
# format must make that unreachable rather than merely unlikely.
# ---------------------------------------------------------------------------

def test_tiny_chunk_size_is_refused(tmp_path):
    """A 1 byte chunk size would wrap the 4 byte counter after 4 GiB."""
    original = tmp_path / "a.txt"
    original.write_text("data")

    with pytest.raises(senc.SencError):
        senc.encrypt_file(original, password=PASSWORD, chunk_size=1, **FAST)
    with pytest.raises(senc.SencError):
        senc.encrypt_file(original, password=PASSWORD, chunk_size=4095, **FAST)


def test_huge_chunk_size_is_refused(tmp_path):
    original = tmp_path / "a.txt"
    original.write_text("data")
    with pytest.raises(senc.SencError):
        senc.encrypt_file(
            original, password=PASSWORD, chunk_size=128 * 1024 * 1024, **FAST
        )


def test_counter_cannot_wrap():
    from senc.core import MAX_CHUNKS, _nonce

    assert len(_nonce(b"12345678", MAX_CHUNKS - 1)) == 12
    with pytest.raises(senc.SencError):
        _nonce(b"12345678", MAX_CHUNKS)


def test_every_chunk_gets_a_different_nonce():
    from senc.core import _nonce

    prefix = b"12345678"
    seen = {_nonce(prefix, i) for i in range(5000)}
    assert len(seen) == 5000


def test_header_with_a_silly_chunk_size_is_rejected(tmp_path):
    """An attacker editing the chunk size in the header must not be obeyed."""
    original = tmp_path / "a.txt"
    original.write_text("data")
    sealed = senc.encrypt_file(original, password=PASSWORD, **FAST)

    raw = bytearray(sealed.read_bytes())
    raw[20:24] = (1).to_bytes(4, "big")
    sealed.write_bytes(bytes(raw))

    with pytest.raises(senc.SencError):
        senc.decrypt_file(sealed, tmp_path / "out.txt", password=PASSWORD)


# ---------------------------------------------------------------------------
# Works on any size and any extension
# ---------------------------------------------------------------------------

def test_chunk_size_grows_with_file_size():
    from senc.core import MAX_CHUNK_SIZE, _auto_chunk_size

    small = _auto_chunk_size(1000)
    petabyte = _auto_chunk_size(4 * 2 ** 50)
    enormous = _auto_chunk_size(500 * 2 ** 50)

    assert small == 1024 * 1024
    assert petabyte > small
    assert enormous == MAX_CHUNK_SIZE


@pytest.mark.parametrize("name", [
    "photo.jpg", "clip.mp4", "archive.tar.gz", "db.sqlite3", "app.exe",
    "README", "noext", "two.dots.here.txt", "with space.pdf", "UPPER.TXT",
    ".hidden", "weird'quote.txt", "छवि.png", "日本語.docx", "1234",
])
def test_any_name_or_extension_round_trips(tmp_path, name):
    original = tmp_path / name
    payload = os.urandom(5000)
    original.write_bytes(payload)

    sealed = senc.encrypt_file(original, password=PASSWORD, **FAST)
    original.unlink()
    restored = senc.decrypt_file(sealed, password=PASSWORD)
    assert restored.read_bytes() == payload


def test_progress_callback_reports_bytes(tmp_path):
    original = tmp_path / "watched.bin"
    original.write_bytes(os.urandom(300_000))

    seen = []
    senc.encrypt_file(
        original, password=PASSWORD, chunk_size=4096,
        progress=seen.append, **FAST
    )
    assert len(seen) > 1
    assert seen == sorted(seen)
    assert seen[-1] == 300_000
