"""Plain-language explanations that `qerckhoff explain` prints."""

from dataclasses import dataclass


@dataclass(frozen=True)
class RuleDoc:
    rule_id: str
    title: str
    what: str
    why: str
    bad: str  # example code that triggers the rule
    fix: str  # the same idea, written safely
    note: str
    corpus_file: str  # file name inside corpus/vulnerable and corpus/fixed
    language: str = "sh"  # file type of the examples: "sh" or "py"
    lab: str | None = None  # a runnable demo, relative to the repo root


def _code(*lines: str) -> str:
    return "\n".join(lines)


_DOCS = (
    RuleDoc(
        rule_id="QK001",
        title="ECB mode",
        what=(
            "ECB (electronic codebook) mode encrypts every 16-byte block on "
            "its own with the same key, so two equal plaintext blocks become "
            "two equal ciphertext blocks."
        ),
        why=(
            "Repetition in the data stays visible in the ciphertext, so "
            "structure leaks even though the key stays secret. Blocks can "
            "also be cut, reordered or replayed without anyone noticing."
        ),
        bad=_code(
            "openssl enc -aes-256-ecb -pbkdf2 -in plan.txt -out plan.enc "
            "-pass env:PW"
        ),
        fix=_code(
            "openssl enc -aes-256-cbc -pbkdf2 -in plan.txt -out plan.enc "
            "-pass env:PW"
        ),
        note=(
            "CBC hides repeated blocks because each block is mixed with the "
            "one before it. It still has no authentication (rule QK007), so "
            "in code prefer an authenticated mode such as AES-GCM."
        ),
        corpus_file="qk001_ecb.sh",
        lab="lab/qk001_ecb_demo.sh",
    ),
    RuleDoc(
        rule_id="QK002",
        title="Static initialisation vector",
        what=(
            "An initialisation vector (IV) is a public starting value that "
            "modes such as CBC need for every message. It must be different "
            "each time. A literal -iv value in a script is the same on every "
            "run."
        ),
        why=(
            "With a fixed IV, equal messages give equal ciphertext, and "
            "messages that start the same share the start of their "
            "ciphertext. An attacker learns what repeats without breaking "
            "anything."
        ),
        bad=_code(
            'openssl enc -aes-256-cbc -K "$KEY_HEX" '
            "-iv 00000000000000000000000000000000 -in a -out b"
        ),
        fix=_code(
            'iv="$(openssl rand -hex 16)"',
            'openssl enc -aes-256-cbc -K "$KEY_HEX" -iv "$iv" -in a -out b',
        ),
        note=(
            "Make a fresh IV for every message with openssl rand and store "
            "it next to the ciphertext. The IV is not secret. In password "
            "mode (no -K) OpenSSL derives key and IV from a random salt for "
            "you."
        ),
        corpus_file="qk002_static_iv.sh",
        lab="lab/qk002_static_iv_demo.sh",
    ),
    RuleDoc(
        rule_id="QK003",
        title="Hardcoded key or password",
        what=(
            "A secret written into a script is a secret written into the "
            "repository, the backups and every copy of the file. The rule "
            "looks for literal -K keys, -k passwords, pass: values and MAC "
            "keys."
        ),
        why=(
            "Anyone who can read the script can decrypt the data. Deleting "
            "the line later does not help, because version control "
            "remembers it. A key that cannot change without editing code "
            "will not be changed."
        ),
        bad=_code(
            "openssl enc -aes-256-cbc -K 00112233445566778899aabbccddeeff "
            '-iv "$IV" -in a -out b'
        ),
        fix=_code('openssl enc -aes-256-cbc -K "$KEY_HEX" -iv "$IV" -in a -out b'),
        note=(
            "Read secrets at run time from the environment, a protected "
            "file or a secrets manager, for example -pass env:APP_PASSWORD. "
            "Environment variables can be read by other processes of the "
            "same user, so a file or a vault is stronger."
        ),
        corpus_file="qk003_hardcoded_key.sh",
    ),
    RuleDoc(
        rule_id="QK004",
        title="Password-based encryption without a salt",
        what=(
            "A salt is random data mixed into the password before the key "
            "is derived. The option -nosalt switches it off, so a given "
            "password always gives the same key and IV."
        ),
        why=(
            "Without a salt an attacker can precompute keys for common "
            "passwords once and use the table against every file. Two files "
            "protected by one password also share a key, and equal "
            "plaintexts give equal ciphertexts."
        ),
        bad=_code("openssl enc -aes-256-cbc -pbkdf2 -nosalt -in a -out b -pass env:PW"),
        fix=_code("openssl enc -aes-256-cbc -pbkdf2 -in a -out b -pass env:PW"),
        note=(
            "Leave the salt on, which is the default. OpenSSL then stores a "
            "random 8-byte salt at the start of the output file, right "
            "after the text Salted__."
        ),
        corpus_file="qk004_no_salt.sh",
        lab="lab/qk004_salt_demo.sh",
    ),
    RuleDoc(
        rule_id="QK005",
        title="Password-based key derivation without PBKDF2",
        what=(
            "When openssl enc gets a password it must turn it into a key. "
            "Without -pbkdf2 it uses a single round of a hash, a method "
            "that only exists for old files."
        ),
        why=(
            "One hash round is very cheap, so an attacker can test billions "
            "of guesses per second on a graphics card. PBKDF2 repeats the "
            "hash many times (set with -iter), which makes every guess "
            "slower by the same factor."
        ),
        bad=_code("openssl enc -aes-256-cbc -in a -out b -pass env:PW"),
        fix=_code(
            "openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -in a -out b "
            "-pass env:PW"
        ),
        note=(
            "Add -pbkdf2 and a high -iter value. A file made without it must "
            "be decrypted without it, so re-encrypt old files when you can. "
            "A slow derivation only helps if the password is hard to guess."
        ),
        corpus_file="qk005_no_pbkdf2.sh",
    ),
    RuleDoc(
        rule_id="QK006",
        title="Broken hash function (MD5, SHA-1)",
        what=(
            "MD5 and SHA-1 are hash functions with known collision attacks. "
            "MD4 is older and worse. The rule flags them in openssl "
            "commands, in md5sum and sha1sum, and in Python's hashlib."
        ),
        why=(
            "If two different inputs can be made to share a digest, a "
            "signature or checksum over one also covers the other. Forged "
            "certificates were built with MD5 collisions, and the first "
            "SHA-1 collision was shown in 2017."
        ),
        bad=_code("openssl dgst -md5 release.tar.gz"),
        fix=_code("openssl dgst -sha256 release.tar.gz"),
        note=(
            "Use SHA-256 or stronger. A checksum that only detects "
            "accidental damage is less critical, but there is no reason to "
            "pick a broken function."
        ),
        corpus_file="qk006_weak_hash.sh",
    ),
    RuleDoc(
        rule_id="QK007",
        title="Encryption without authentication",
        what=(
            "CBC, CFB, OFB and CTR keep data secret but do nothing to "
            "detect changes. Someone who can modify the ciphertext can "
            "modify the plaintext in a predictable way."
        ),
        why=(
            "In CTR mode, flipping a ciphertext bit flips the same "
            "plaintext bit. In CBC, flipping a bit in one block flips that "
            "bit in the next block and garbles the current one. Padding "
            "errors can even reveal the plaintext (a padding oracle)."
        ),
        bad=_code("openssl enc -aes-256-ctr -pbkdf2 -in order.txt -out order.enc"),
        fix=_code(
            "from cryptography.hazmat.primitives.ciphers.aead import AESGCM",
            "ciphertext = AESGCM(key).encrypt(nonce, data, None)",
        ),
        note=(
            "Use an authenticated mode such as AES-GCM or "
            "ChaCha20-Poly1305, or add a MAC (encrypt-then-MAC). The "
            "openssl enc tool has no authenticated mode, so use a library. "
            "Qerckhoff reports CTR, CFB and OFB in openssl enc (plain CBC is "
            "not reported there) and stays quiet when the file also computes a "
            "MAC. In Python it reports the cryptography modes CBC, CTR, CFB "
            "and OFB unless the file also uses an AEAD cipher or hmac."
        ),
        corpus_file="qk007_unauth_mode.sh",
    ),
    RuleDoc(
        rule_id="QK008",
        title="Insecure random numbers",
        what=(
            "General purpose generators such as Python's random module, "
            "C's rand() and the shell's $RANDOM are made for speed and "
            "simulations. Their output can be predicted from a few samples."
        ),
        why=(
            "Keys, IVs, salts and tokens made with them can be guessed, no "
            "matter how strong the cipher is."
        ),
        bad=_code(
            "import random",
            "key = bytes(random.randrange(256) for _ in range(32))",
        ),
        fix=_code("import secrets", "key = secrets.token_bytes(32)"),
        note=(
            "Use the operating system's cryptographic generator: openssl "
            "rand in the shell, secrets or os.urandom in Python, "
            "getrandom() in C. Qerckhoff only reports $RANDOM and Python random "
            "calls on a line that also names a key, iv, salt, nonce, token, "
            "secret or password."
        ),
        corpus_file="qk008_insecure_rng.sh",
        language="py",
    ),
    RuleDoc(
        rule_id="QK009",
        title="Legacy cipher (DES, 3DES, RC4)",
        what=(
            "DES, 3DES, RC4 and RC2 are old ciphers. DES has a 56-bit key, "
            "3DES uses 64-bit blocks, RC4 has a biased keystream and RC2 "
            "is weak and obsolete."
        ),
        why=(
            "A 56-bit DES key can be brute-forced with modest hardware. The "
            "64-bit blocks of 3DES allow the Sweet32 attack on long "
            "connections, and RC4 biases have been used against TLS. "
            "Standards bodies have retired all of them."
        ),
        bad=_code("openssl enc -des3 -pbkdf2 -in a -out b -pass env:PW"),
        fix=_code("openssl enc -aes-256-cbc -pbkdf2 -in a -out b -pass env:PW"),
        note=(
            "Use AES with a 128 or 256-bit key (AES-256-GCM in code) or "
            "ChaCha20-Poly1305. Keep a legacy cipher only to read old data, "
            "and re-encrypt that data."
        ),
        corpus_file="qk009_legacy_cipher.sh",
    ),
)

RULE_DOCS: dict[str, RuleDoc] = {doc.rule_id: doc for doc in _DOCS}
