"""Tests for the C versions of QK001, QK006, QK007, QK008 and QK009."""

import pytest

from qerckhoff.core.severity import Severity
from qerckhoff.scanner import scan_text


def found(rule_id: str, text: str, path: str = "demo.c"):
    return [f for f in scan_text(path, text) if f.rule_id == rule_id]


# --- QK001 -----------------------------------------------------------------

QK001_FLAGGED = [
    "x = EVP_aes_128_ecb();\n",
    "x = EVP_des_ecb();\n",
    "AES_ecb_encrypt(in, out, &key, AES_ENCRYPT);\n",
    "DES_ecb_encrypt(in, out, &ks, DES_ENCRYPT);\n",
    'x = EVP_get_cipherbyname("aes-128-ecb");\n',
    'x = EVP_CIPHER_fetch(NULL, "AES-256-ECB", NULL);\n',
]

QK001_QUIET = [
    "x = EVP_aes_256_gcm();\n",
    "x = EVP_aes_128_cbc();\n",
    'x = EVP_get_cipherbyname("aes-128-gcm");\n',
    "// x = EVP_aes_128_ecb();\n",
    'puts("EVP_aes_128_ecb()");\n',
    "openssl enc -aes-128-ecb -in a -out b\n",
]


@pytest.mark.parametrize("text", QK001_FLAGGED)
def test_qk001_flags_ecb(text):
    assert len(found("QK001", text)) == 1


@pytest.mark.parametrize("text", QK001_QUIET)
def test_qk001_ignores_other_code(text):
    assert found("QK001", text) == []


def test_qk001_severity_and_line():
    [finding] = found("QK001", "int a;\n\nx = EVP_aes_128_ecb();\n")
    assert finding.severity is Severity.HIGH
    assert finding.line == 3
    assert finding.snippet == "x = EVP_aes_128_ecb();"


# --- QK006 -----------------------------------------------------------------

QK006_FLAGGED = [
    ("x = EVP_md5();\n", "MD5"),
    ("x = EVP_md4();\n", "MD4"),
    ("x = EVP_sha1();\n", "SHA-1"),
    ("MD5(data, n, out);\n", "MD5"),
    ("SHA1(data, n, out);\n", "SHA-1"),
    ("MD5_Init(&ctx);\n", "MD5"),
    ('x = EVP_get_digestbyname("sha1");\n', "SHA-1"),
    ('x = EVP_get_digestbyname("MD5");\n', "MD5"),
    ('x = EVP_MD_fetch(NULL, "SHA-1", NULL);\n', "SHA-1"),
]

QK006_QUIET = [
    "x = EVP_sha256();\n",
    "SHA256(data, n, out);\n",
    "SHA256_Init(&ctx);\n",
    'x = EVP_get_digestbyname("sha256");\n',
    'x = EVP_MD_fetch(NULL, "SHA2-256", NULL);\n',
    "/* MD5(data, n, out); */\n",
]


@pytest.mark.parametrize(("text", "label"), QK006_FLAGGED)
def test_qk006_flags_weak_hashes(text, label):
    [finding] = found("QK006", text)
    assert finding.message.startswith(label + " ")


@pytest.mark.parametrize("text", QK006_QUIET)
def test_qk006_ignores_strong_hashes(text):
    assert found("QK006", text) == []


def test_qk006_severity_and_line():
    [finding] = found("QK006", "\nx = EVP_md5();\n")
    assert finding.severity is Severity.MEDIUM
    assert finding.line == 2


# --- QK007 -----------------------------------------------------------------

QK007_FLAGGED = [
    ("x = EVP_aes_256_ctr();\n", "CTR"),
    ("x = EVP_aes_128_cbc();\n", "CBC"),
    ("x = EVP_aes_128_cfb8();\n", "CFB8"),
    ("x = EVP_aes_128_cfb128();\n", "CFB128"),
    ("x = EVP_aes_256_ofb();\n", "OFB"),
    ("x = EVP_des_ede3_cbc();\n", "CBC"),
]

QK007_QUIET = [
    "x = EVP_aes_256_gcm();\n",
    "x = EVP_aes_256_ecb();\n",
    "x = EVP_aes_128_cbc_hmac_sha256();\n",
    "// x = EVP_aes_256_ctr();\n",
]

CTR = "x = EVP_aes_256_ctr();\n"


@pytest.mark.parametrize(("text", "mode"), QK007_FLAGGED)
def test_qk007_flags_unauthenticated_modes(text, mode):
    [finding] = found("QK007", text)
    assert finding.message.startswith(mode + " ")


@pytest.mark.parametrize("text", QK007_QUIET)
def test_qk007_ignores_other_code(text):
    assert found("QK007", text) == []


@pytest.mark.parametrize(
    "extra",
    [
        "y = EVP_aes_256_gcm();\n",
        "y = EVP_aes_128_ccm();\n",
        "y = EVP_chacha20_poly1305();\n",
        "HMAC(EVP_sha256(), k, 16, d, n, o, &len);\n",
    ],
)
def test_qk007_authentication_in_the_same_file_clears_it(extra):
    assert found("QK007", CTR + extra) == []
    assert found("QK007", extra + CTR) == []


def test_qk007_severity_and_line():
    [finding] = found("QK007", "\n\nx = EVP_aes_256_ctr();\n")
    assert finding.severity is Severity.MEDIUM
    assert finding.line == 3


# --- QK008 -----------------------------------------------------------------

QK008_FLAGGED = [
    "key[i] = rand() % 256;\n",
    "int iv = random();\n",
    "unsigned salt = rand_r(&seed);\n",
    "double token = drand48();\n",
    "nonce = lrand48();\n",
]

QK008_QUIET = [
    "int dice = rand() % 6;\n",
    "// key = rand();\n",
    "ok = RAND_bytes(key, 16);\n",
    'puts("key rand()");\n',
    "srand(key);\n",
    "monkey = rand();\n",
]


@pytest.mark.parametrize("text", QK008_FLAGGED)
def test_qk008_flags_rand_next_to_a_secret_name(text):
    assert len(found("QK008", text)) == 1


@pytest.mark.parametrize("text", QK008_QUIET)
def test_qk008_ignores_other_uses(text):
    assert found("QK008", text) == []


def test_qk008_two_calls_on_one_line_give_one_finding():
    assert len(found("QK008", "key = rand() + rand();\n")) == 1


def test_qk008_severity_line_and_message():
    [finding] = found("QK008", "int a;\n\nkey[0] = rand();\n")
    assert finding.severity is Severity.HIGH
    assert finding.line == 3
    assert "rand()" in finding.message


# --- QK009 -----------------------------------------------------------------

QK009_FLAGGED = [
    ("x = EVP_des_cbc();\n", "DES"),
    ("x = EVP_des_ede3_cbc();\n", "3DES"),
    ("x = EVP_des_ede_cbc();\n", "3DES"),
    ("x = EVP_rc4();\n", "RC4"),
    ("x = EVP_rc2_cbc();\n", "RC2"),
    ("DES_ecb_encrypt(a, b, &ks, DES_ENCRYPT);\n", "DES"),
    ("DES_ede3_cbc_encrypt(a, b, n, &k1, &k2, &k3, &iv, 1);\n", "3DES"),
    ("RC4_set_key(&key, 16, data);\n", "RC4"),
    ('x = EVP_get_cipherbyname("des-ede3-cbc");\n', "3DES"),
    ('x = EVP_get_cipherbyname("DES-CBC");\n', "DES"),
    ('x = EVP_CIPHER_fetch(NULL, "RC4", NULL);\n', "RC4"),
]

QK009_QUIET = [
    "x = EVP_aes_256_gcm();\n",
    'x = EVP_get_cipherbyname("aes-256-gcm");\n',
    "describe_des(x);\n",
    "DESCRIBE(x);\n",
    "my_DES_helper();\n",
]


@pytest.mark.parametrize(("text", "label"), QK009_FLAGGED)
def test_qk009_flags_legacy_ciphers(text, label):
    [finding] = found("QK009", text)
    assert finding.message.startswith(label + " ")


@pytest.mark.parametrize("text", QK009_QUIET)
def test_qk009_ignores_modern_or_unrelated_code(text):
    assert found("QK009", text) == []


def test_qk009_severity_and_line():
    [finding] = found("QK009", "\nx = EVP_rc4();\n")
    assert finding.severity is Severity.HIGH
    assert finding.line == 2


# --- file types ------------------------------------------------------------


@pytest.mark.parametrize("path", ["demo.h", "DEMO.C", "dir/demo.c"])
def test_headers_and_upper_case_names_are_read_as_c(path):
    assert len(found("QK001", "x = EVP_aes_128_ecb();\n", path)) == 1


def test_the_other_rules_stay_quiet_on_c_files():
    text = "int main(void) { return 0; }\n"
    assert scan_text("demo.c", text) == []
