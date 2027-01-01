"""Tests for the bit-flip demo (toy keystream cipher and encrypt-then-MAC)."""

import subprocess
import sys
from pathlib import Path

import pytest

from qerckhoff import demo_bitflip as demo

ROOT = Path(__file__).resolve().parents[1]
LAB_SCRIPT = ROOT / "lab" / "qk007_bitflip_demo.sh"

KEY = bytes(range(32))
NONCE = bytes(range(16))


def test_encrypt_then_decrypt_round_trips():
    ciphertext = demo.encrypt(KEY, NONCE, demo.MESSAGE)
    assert demo.decrypt(KEY, NONCE, ciphertext) == demo.MESSAGE


def test_ciphertext_differs_from_plaintext():
    assert demo.encrypt(KEY, NONCE, demo.MESSAGE) != demo.MESSAGE


@pytest.mark.parametrize("length", [0, 1, 31, 32, 33, 100])
def test_keystream_has_requested_length(length):
    assert len(demo.keystream(KEY, NONCE, length)) == length


def test_different_nonce_gives_different_keystream():
    other = bytes(16)
    assert demo.keystream(KEY, NONCE, 32) != demo.keystream(KEY, other, 32)


def test_tamper_changes_only_the_target_byte():
    ciphertext = demo.encrypt(KEY, NONCE, demo.MESSAGE)
    changed = demo.tamper(ciphertext, 10, b"0", b"9")
    pairs = zip(ciphertext, changed, strict=True)
    differing = [i for i, (a, b) in enumerate(pairs) if a != b]
    assert differing == [10]


def test_tamper_does_not_modify_its_input():
    ciphertext = demo.encrypt(KEY, NONCE, demo.MESSAGE)
    copy = bytes(ciphertext)
    demo.tamper(ciphertext, 10, b"0", b"9")
    assert ciphertext == copy


def test_tampering_without_the_key_changes_the_plaintext():
    offset = demo.MESSAGE.index(demo.OLD)
    ciphertext = demo.encrypt(KEY, NONCE, demo.MESSAGE)
    changed = demo.tamper(ciphertext, offset, demo.OLD, demo.NEW)
    expected = demo.MESSAGE.replace(demo.OLD, demo.NEW)
    assert demo.decrypt(KEY, NONCE, changed) == expected
    assert expected == b"PAY ALICE 9100 EUR"


def test_tamper_rejects_different_lengths():
    with pytest.raises(ValueError):
        demo.tamper(b"abc", 0, b"a", b"bc")


def test_tamper_rejects_a_change_outside_the_data():
    with pytest.raises(ValueError):
        demo.tamper(b"abc", 3, b"a", b"b")


def test_sealed_message_round_trips():
    sealed = demo.seal(KEY, NONCE, demo.MESSAGE)
    assert demo.open_sealed(KEY, sealed) == demo.MESSAGE


def test_sealed_message_rejects_any_single_changed_byte():
    sealed = demo.seal(KEY, NONCE, demo.MESSAGE)
    for position in range(len(sealed)):
        broken = bytearray(sealed)
        broken[position] ^= 0x01
        with pytest.raises(ValueError):
            demo.open_sealed(KEY, bytes(broken))


def test_sealed_message_rejects_the_wrong_key():
    sealed = demo.seal(KEY, NONCE, demo.MESSAGE)
    with pytest.raises(ValueError):
        demo.open_sealed(bytes(32), sealed)


def test_sealed_message_rejects_truncated_input():
    with pytest.raises(ValueError):
        demo.open_sealed(KEY, b"short")


def test_run_demo_shows_both_outcomes():
    result = demo.run_demo(KEY, NONCE)
    assert result.unprotected_plaintext == b"PAY ALICE 9100 EUR"
    assert result.rejected is True
    assert "modified" in result.error
    assert result.offset == 10


def test_run_demo_works_with_random_key_and_nonce():
    result = demo.run_demo()
    assert result.unprotected_plaintext == b"PAY ALICE 9100 EUR"
    assert result.rejected is True


def test_main_prints_both_outcomes(capsys):
    assert demo.main([]) == 0
    out = capsys.readouterr().out
    assert "PAY ALICE 9100 EUR" in out
    assert "rejected" in out


def test_module_runs_from_the_command_line():
    result = subprocess.run(
        [sys.executable, "-m", "qerckhoff.demo_bitflip"],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    assert result.returncode == 0
    assert "9100" in result.stdout


def test_lab_script_exists_and_starts_with_a_shebang():
    assert LAB_SCRIPT.is_file()
    assert LAB_SCRIPT.read_bytes().startswith(b"#!/usr/bin/env bash")


def test_lab_script_has_unix_line_endings():
    assert b"\r" not in LAB_SCRIPT.read_bytes()


def test_lab_script_shows_the_attack_only():
    text = LAB_SCRIPT.read_text(encoding="utf-8")
    assert "-aes-128-ctr" in text
    assert "-hmac" not in text  # a MAC would silence QK007 on this file
    assert "set -eu" in text
