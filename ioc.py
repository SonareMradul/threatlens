"""IOC validation, refanging, type detection and normalisation (DFD process 1.0)."""
import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}
HEX_RE = re.compile(r"^[0-9a-f]+$")
LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
TLD_RE = re.compile(r"^(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})$")
MAX_LEN = 2048


@dataclass
class ParsedIOC:
    raw: str
    type: str            # domain | url | ip | hash
    value: str           # normalised value stored in the DB
    host: str | None     # hostname / IP used for lexical analysis (None for hashes)
    subtype: str | None = None   # md5 | sha1 | sha256 for hashes


def refang(s: str) -> str:
    """Undo the common 'defanging' analysts use when sharing IOCs."""
    s = s.strip()
    s = re.sub(r"^hxxp", "http", s, flags=re.I)
    return s.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("[://]", "://")


def _valid_domain(host: str) -> bool:
    if len(host) > 253 or "." not in host:
        return False
    labels = host.split(".")
    return all(LABEL_RE.match(l) for l in labels) and bool(TLD_RE.match(labels[-1]))


def parse_ioc(raw: str) -> ParsedIOC:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("Indicator is empty")
    s = refang(raw)
    if len(s) > MAX_LEN or any(ord(c) < 33 for c in s):
        raise ValueError("Indicator contains whitespace/control characters or is too long")

    low = s.lower()
    if HEX_RE.match(low) and len(low) in HASH_LENGTHS:
        return ParsedIOC(raw, "hash", low, None, HASH_LENGTHS[len(low)])

    try:
        ip = ipaddress.ip_address(s.strip("[]"))
        return ParsedIOC(raw, "ip", str(ip), str(ip))
    except ValueError:
        pass

    has_scheme = "://" in low
    if has_scheme or "/" in low or "?" in low:
        parts = urlsplit(low if has_scheme else "http://" + low)
        if has_scheme and parts.scheme not in ("http", "https", "ftp"):
            raise ValueError("Unsupported URL scheme")
        host = (parts.hostname or "").strip("[]")
        try:
            ipaddress.ip_address(host)
            host_ok = True
        except ValueError:
            host_ok = _valid_domain(host)
        if not host_ok:
            raise ValueError("URL has an invalid hostname")
        # The scheme is stripped so http:// and https:// variants de-duplicate.
        netloc = parts.netloc.split("@")[-1]
        rest = parts.path + (("?" + parts.query) if parts.query else "")
        value = netloc + (rest if rest not in ("", "/") else "")
        return ParsedIOC(raw, "url", value.rstrip("/") if not parts.query else value, host)

    host = low.rstrip(".")
    if _valid_domain(host):
        return ParsedIOC(raw, "domain", host, host)
    raise ValueError("Not a valid IP address, domain, URL or MD5/SHA-1/SHA-256 hash")
