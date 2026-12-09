"""Local few-shot classification of observed alert signatures."""
from __future__ import annotations

import math
import re
import unicodedata
from collections import Counter
from functools import lru_cache


_EXAMPLES = {
    "remote_execution": (
        "remote code execution", "remote command execution", "remote arbitrary code evaluation",
        "execute commands remotely", "operating system command injection", "os command injection",
        "command injection", "code injection", "insecure deserialization", "deserialization vulnerability",
    ),
    "web_exploit": (
        "sql injection", "injected database query", "directory traversal", "path traversal",
        "file inclusion", "arbitrary file upload", "server side request forgery", "xml external entity",
        "authentication bypass on web service", "public web application exploited", "sqli", "ssrf", "xxe",
    ),
    "remote_service_exploit": (
        "exploit remote service", "smb exploitation", "smb exploit", "remote service exploitation",
    ),
    "credential_guessing": (
        "password guessing", "brute force", "password blasting", "password spraying", "credential stuffing",
        "repeated login failures", "repeated authentication attempts", "guessing account secrets",
    ),
    "service_scan": (
        "active scanning", "scan open ports", "port sweep", "enumerate listening services",
        "network service discovery", "port scanner", "port scan", "nmap", "zgrab", "masscan",
    ),
    "c2_channel": (
        "command and control", "controller callback", "periodic beacon to controller", "remote operator heartbeat",
        "rat connection", "trojan beacon", "rat heartbeat", "reverse shell", "botnet callback", "botnet beacon",
        "beacon to controller", "controller beacon", "SilverFox onconnect", "silverfox onconnect", "backdoor onconnect packet",
    ),
    "web_shell": ("webshell", "web shell", "server side shell implant", "web based command console"),
    "pool_session": (
        "mining authorize", "mining subscribe", "stratum login", "monero login", "compute worker pool handshake",
        "monero job protocol", "monero protocol job id", "monero keepalive protocol",
    ),
    "mining_work": (
        "mining submit", "xmrig submit", "submit mining share", "mining share submission", "proof of work submission",
    ),
    "network_dos": ("network denial of service", "ddos", "syn flood", "traffic flood"),
    "tunnel": (
        "port forwarding", "reverse proxy", "reverse tunnel", "socks5", "zerotier", "frp", "chisel",
        "bittorrent", "vpn", "proxy tool",
    ),
}

_WORD_EQUIVALENTS = {
    "commond": "command", "executiom": "execution", "rce": "execution", "execute": "execution",
    "guesses": "guessing", "guess": "guessing", "accounts": "account", "credentials": "credential",
    "authentication": "login", "authenticate": "login", "authentications": "login", "logon": "login", "signon": "login",
    "failures": "failure", "failed": "failure", "submission": "submit", "submits": "submit",
    "remotely": "remote", "commands": "command", "services": "service", "ports": "port",
    "enumeration": "enumerate", "exploited": "exploit", "exploitation": "exploit", "beaconing": "beacon",
    "c2": "controller", "keepalived": "keepalive",
}
_CHINESE_PHRASES = {
    "远程执行任意代码": "remote code execution", "远程命令执行": "remote command execution",
    "端口扫描": "port scan", "口令猜测": "password guessing", "反复登录失败": "repeated login failures",
    "控制端回连": "controller callback", "矿池握手": "compute worker pool handshake",
}
_SIGNATURE_BOILERPLATE = frozenset(("a", "an", "the", "to", "of", "on", "in", "via", "for", "with",
                                    "generic", "detected", "detection", "message", "signature"))


def signature_tokens(value: str) -> tuple[str, ...]:
    # Alert feeds use prose, camel case, or separator-delimited signatures.
    normalized = unicodedata.normalize("NFKC", value[:512])
    normalized = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", normalized).casefold()
    normalized = re.sub(r"\bcve[-_ ]\d{4}[-_ ]\d+\b", " ", normalized)
    for phrase, alias in _CHINESE_PHRASES.items():
        normalized = normalized.replace(phrase, f" {alias} ")
    normalized = normalized.replace("reverseshell", "reverse shell").replace("bruteforce", "brute force")
    normalized = re.sub(r"(?<![a-z0-9])rce(?![a-z0-9])", "remote code execution", normalized)
    return tuple(_WORD_EQUIVALENTS.get(word, word) for word in re.findall(r"[a-z0-9]+|[\u4e00-\u9fff]+", normalized)
                 if word not in _SIGNATURE_BOILERPLATE)


def _features(tokens: tuple[str, ...], max_distance: int = 1) -> frozenset[tuple[str, ...]]:
    words = {(word,) for word in tokens}
    pairs = {pair for distance in range(1, max_distance + 1) for pair in zip(tokens, tokens[distance:])}
    return frozenset(words | pairs)


_PROFILES = {label: tuple(_features(signature_tokens(example)) for example in examples)
             for label, examples in _EXAMPLES.items()}
_CLASS_FREQUENCY = Counter(feature for profiles in _PROFILES.values() for feature in frozenset().union(*profiles))
_WEIGHTS = {feature: 1 + math.log((1 + len(_PROFILES)) / (1 + freq)) for feature, freq in _CLASS_FREQUENCY.items()}
_PROFILE_WEIGHTS = {profile: sum(_WEIGHTS[f] for f in sorted(profile))
                    for profiles in _PROFILES.values() for profile in profiles}


@lru_cache(maxsize=4096)
def match_behavior(tokens: tuple[str, ...]) -> str:
    """Select an exemplar class only when its behavior cues are strong and distinguishable."""
    # Allow vendor-specific tokens between the words that describe a behavior.
    observed = _features(tokens, max_distance=4)
    scores = []
    for label, profiles in _PROFILES.items():
        scores.append((max(
            sum(_WEIGHTS[f] for f in sorted(observed.intersection(profile))) / _PROFILE_WEIGHTS[profile]
            for profile in profiles
        ), label))
    (best, label), (runner_up, _) = sorted(scores, reverse=True)[:2]
    return label if best >= 0.72 and best - runner_up >= 0.13 else ""
