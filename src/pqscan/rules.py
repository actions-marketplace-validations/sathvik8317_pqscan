"""Regex rules for quantum-vulnerable key generation and use.

Named groups in a pattern refine the algorithm label:
  size   key bits   -> "RSA-2048"
  curve  curve name -> "ECDSA P-256"

Risk levels:
  critical  already weak today (RSA under 2048 bits)
  high      key exchange or general-purpose keys: traffic recorded now can be
            decrypted later by a quantum computer ("harvest now, decrypt later")
  medium    signatures: only forgeable once a quantum computer exists
"""

import re
from dataclasses import dataclass

from pqscan.walker import line_at, snippet

KEM = "ML-KEM-768 (encryption/key exchange) or ML-DSA-65 (signatures)"
KEX = "hybrid X25519MLKEM768, then ML-KEM-768"
SIG = "ML-DSA-65 (or SLH-DSA)"

COMMENT_PREFIXES = ("#", "//", "/*", "*")
IGNORE_MARK = "pqscan: ignore"  # put in a comment on a line to skip it

CURVES = {
    "secp256r1": "P-256", "prime256v1": "P-256", "p256": "P-256", "p-256": "P-256",
    "secp384r1": "P-384", "p384": "P-384", "p-384": "P-384",
    "secp521r1": "P-521", "p521": "P-521", "p-521": "P-521",
}


@dataclass(frozen=True)
class Rule:
    id: str
    algorithm: str
    risk: str
    replacement: str
    patterns: tuple[re.Pattern[str], ...]
    unless: re.Pattern[str] | None = None  # skip a match that also contains this
    unless_near: re.Pattern[str] | None = None  # skip a match with this close by


@dataclass(frozen=True)
class Finding:
    rule_id: str
    algorithm: str
    risk: str
    replacement: str
    path: str
    line: int
    snippet: str


def _rule(id, algorithm, risk, replacement, *patterns, unless=None, unless_near=None):
    return Rule(
        id, algorithm, risk, replacement, tuple(re.compile(p) for p in patterns),
        re.compile(unless) if unless else None,
        re.compile(unless_near) if unless_near else None,
    )


# An ML-KEM call next to an elliptic-curve one is a hybrid key exchange, which is what we recommend.
ML_KEM_CALL = r"(?i)ml_?kem\w*\.(?:generate|new(?:en|de)capsulation)|\.encapsulate\("
NEAR = 600  # characters on each side

# The size or curve is optional in these patterns: a call with a variable is still key generation.
RULES = [
    # RSA key generation
    _rule(
        "RSA_KEYGEN", "RSA", "high", KEM,
        r"rsa\.generate_private_key\((?:[^)]*?key_size\s*=\s*(?P<size>\d+))?",  # Python cryptography
        r"RSA\.generate\((?:\s*(?P<size>\d+))?",  # pycryptodome
        r"rsa\.GenerateKey\((?:[^,)]+,\s*(?P<size>\d+))?",  # Go
        r"generateKeyPair(?:Sync)?\(\s*['\"]rsa['\"](?:[^)]*?modulusLength:\s*(?P<size>\d+))?",  # Node
        r"KeyPairGenerator\.getInstance\(\s*\"RSA\"",  # Java
    ),
    # Elliptic-curve key generation (use not known from the call: signing or key exchange)
    _rule(
        "ECC_KEYGEN", "ECC", "high", KEM,
        r"ec\.generate_private_key\((?:\s*ec\.(?P<curve>SECP\w+)\()?",  # Python
        r"generateKeyPair(?:Sync)?\(\s*['\"]ec['\"](?:[^)]*?namedCurve:\s*['\"](?P<curve>[\w-]+))?",  # Node
        r"KeyPairGenerator\.getInstance\(\s*\"EC\"",  # Java
    ),
    # ECDSA signatures
    _rule(
        "ECDSA", "ECDSA", "medium", SIG,
        r"ec\.ECDSA\(",  # Python
        r"ecdsa\.GenerateKey\((?:\s*elliptic\.(?P<curve>P\d+)\()?",  # Go
        r"Signature\.getInstance\(\s*\"\w*withECDSA\"",  # Java
    ),
    # RSA signatures
    _rule(
        "RSA_SIGNATURE", "RSA signature", "medium", SIG,
        r"Signature\.getInstance\(\s*\"\w*with(?:RSA|RSASSA-PSS)\"",  # Java
    ),
    # ECDH key exchange
    _rule(
        "ECDH", "ECDH", "high", KEX,
        r"ec\.ECDH\(",  # Python
        r"ecdh\.(?P<curve>P\d+)\(\)",  # Go
        r"KeyAgreement\.getInstance\(\s*\"ECDH\"",  # Java
        r"createECDH\(\s*['\"](?P<curve>[\w-]+)",  # Node
        unless_near=ML_KEM_CALL,
    ),
    _rule(
        "X25519", "X25519", "high", KEX,
        r"X25519PrivateKey\.generate\(",  # Python
        r"ecdh\.X25519\(\)",  # Go
        unless_near=ML_KEM_CALL,
    ),
    _rule(
        "ED25519", "Ed25519", "medium", SIG,
        r"Ed25519PrivateKey\.generate\(",  # Python
        r"ed25519\.GenerateKey\(",  # Go
    ),
    # JWT asymmetric signing algorithms
    _rule(
        "JWT_ASYMMETRIC", "JWT", "medium", SIG,
        r"['\"](?P<jwt>(?:RS|PS|ES)(?:256|384|512))['\"]",
    ),
]


def _label(rule: Rule, groups: dict[str, str | None]) -> str:
    if groups.get("size"):
        return f"{rule.algorithm}-{groups['size']}"
    if groups.get("curve"):
        curve = groups["curve"]
        return f"{rule.algorithm} {CURVES.get(curve.lower(), curve)}"
    if groups.get("jwt"):
        return f"{rule.algorithm} {groups['jwt']}"
    return rule.algorithm


def _risk(rule: Rule, groups: dict[str, str | None]) -> str:
    size = groups.get("size")
    if size and int(size) < 2048:
        return "critical"
    return rule.risk


def _inside_longer_name(text: str, start: int) -> bool:
    # Word-boundary check done here, not as a leading \b in the patterns: a leading \b
    # stops Python's regex engine from fast-searching the literal prefix (~10x slower).
    return text[start].isalnum() and start > 0 and (text[start - 1].isalnum() or text[start - 1] == "_")


# OpenSSL names of ciphers that send the session key encrypted to the server's RSA key.
# ECDHE-RSA-AES128-SHA is fine and so is a "!" or "-" in front (taken out of the list).
STATIC_RSA = (
    r"(?<![-\w!+])(?:(?:AES|CAMELLIA|ARIA)\d*-(?:GCM-|CCM8?|CBC-)?(?:SHA\d*)?|DES-CBC3-SHA|RC4-(?:SHA|MD5)"
    r"|kRSA\b|RSA(?=\+))"
)

# Config directives: checked in every non-doc text file (sshd_config, nginx.conf, ...).
CONFIG_RULES = [
    _rule(
        "SSH_KEX_NO_PQ", "SSH key exchange (no PQ)", "high",
        "put mlkem768x25519-sha256 (OpenSSH 9.9+) first in KexAlgorithms",
        r"KexAlgorithms[ \t]+[^\n]+",
        # +, - and ^ edit OpenSSH's default list, which has a PQ method since 9.0
        unless=r"(?i)mlkem|sntrup|KexAlgorithms[ \t]+[-+^]",
    ),
    _rule(
        "TLS_OLD_PROTOCOL", "TLS 1.0/1.1", "critical",
        "allow only TLSv1.2 and TLSv1.3",
        r"ssl_protocols[^;\n]*?(?<![\w.])TLSv1(?:\.[01])?(?![\w.])",  # nginx
        r"SSLProtocol[^\n]*?(?<![-\w.])\+?TLSv1(?:\.[01])?(?![\w.])",  # Apache. pqscan: ignore
        # Apache's "all" includes both, so each must be taken out again
        r"SSLProtocol[ \t]+\+?(?i:all)\b(?!(?=[^\n]*-TLSv1(?![.\d]))[^\n]*-TLSv1\.1)[^\n]*",
    ),
    _rule(
        "TLS_GROUPS_NO_PQ", "TLS key exchange (no PQ)", "high",
        "put X25519MLKEM768 first (OpenSSL 3.5+), e.g. ssl_ecdh_curve X25519MLKEM768:X25519",
        r"ssl_ecdh_curve[ \t]+[^;\n]+",  # nginx
        r"ssl_conf_command[ \t]+(?:Groups|Curves)[ \t]+[^;\n]+",  # nginx
        r"SSLOpenSSLConfCmd[ \t]+(?:Groups|Curves|ECDHParameters)[ \t]+[^\n]+",  # Apache
        unless=r"(?i)mlkem|\bauto(?:matic)?\b",  # OpenSSL 3.5's default list already has X25519MLKEM768
    ),
    _rule(
        "TLS_STATIC_RSA", "RSA key exchange (no forward secrecy)", "high",
        "keep only ECDHE ciphers (add :!kRSA), then TLS 1.3 with X25519MLKEM768",
        r"ssl_ciphers[ \t]+[^;]{0,4000}?" + STATIC_RSA,  # nginx, may span lines
        r"SSLCipherSuite[ \t]+[^\n]*?" + STATIC_RSA,  # Apache
        r"ssl-default-(?:bind|server)-ciphers[ \t]+[^\n]*?" + STATIC_RSA,  # HAProxy
    ),
]


def match_rules(text: str, path: str, rules: list[Rule] = RULES) -> list[Finding]:
    findings = []
    for rule in rules:
        for pattern in rule.patterns:
            for m in pattern.finditer(text):
                if _inside_longer_name(text, m.start()):
                    continue
                if rule.unless and rule.unless.search(m.group(0)):
                    continue
                if rule.unless_near and rule.unless_near.search(
                    text[max(0, m.start() - NEAR) : m.end() + NEAR]
                ):
                    continue
                line = line_at(text, m.start())
                code = snippet(text, line)
                if code.startswith(COMMENT_PREFIXES) or IGNORE_MARK in code:
                    continue
                groups = m.groupdict()
                findings.append(
                    Finding(
                        rule.id, _label(rule, groups), _risk(rule, groups), rule.replacement,
                        path, line, code,
                    )
                )
    return findings
