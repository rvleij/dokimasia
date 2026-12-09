"""Offline Mozilla PSL lookup, including PRIVATE, wildcard and exception rules.

The bundled list is kept verbatim with its MPL-2.0 notice. Unknown suffixes
retain the exact host rather than applying PSL's tenant-merging default '*'.
No network or changes to the legacy features.registrable_domain helper.
"""
from functools import lru_cache
from pathlib import Path
import re
import unicodedata

_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')


def ascii_host(host):
    """Canonical IDNA DNS name, or None for invalid/ambiguous input.

    Use the stdlib IDNA codec, but reject its lossy transitional mappings
    (e.g. sharp-s -> ss) rather than merging distinct IDNA2008 tenants.
    Such names can still be supplied as their unambiguous ASCII A-labels.
    """
    if not isinstance(host, str):
        return None
    host = host.translate(str.maketrans({'。': '.', '．': '.', '｡': '.'}))
    host = unicodedata.normalize('NFC', host.strip().rstrip('.').lower())
    try:
        labels = []
        for label in host.split('.'):
            encoded = label.encode('idna').decode('ascii')
            if not _LABEL.fullmatch(encoded):
                return None
            if not label.isascii() and encoded.encode('ascii').decode('idna') != label:
                return None
            # Validate A-label syntax even when IDNA2003 cannot round-trip a
            # valid IDNA2008 label (e.g. xn--fa-hia).
            if encoded.startswith('xn--'):
                decoded = encoded[4:].encode('ascii').decode('punycode')
                if decoded.isascii() or decoded.encode('punycode').decode('ascii') != encoded[4:]:
                    return None
            labels.append(encoded)
        result = '.'.join(labels)
        if len(result) > 253 or len(labels) < 2 or result.replace('.', '').isdigit():
            return None
        return result
    except UnicodeError:
        return None


@lru_cache(maxsize=2)
def _rules(include_private=True):
    exact, wildcard, exception = set(), set(), set()
    text = Path(__file__).with_name('public_suffix_list.dat').read_text(encoding='utf-8')
    for line in text.splitlines():
        if not include_private and line == '// ===BEGIN PRIVATE DOMAINS===':
            break
        rule = line.split('//', 1)[0].strip()
        if not rule:
            continue
        target = exception if rule.startswith('!') else wildcard if rule.startswith('*.') else exact
        rule = rule.removeprefix('!').removeprefix('*.')
        # Rules also include single-label TLDs, unlike sender hosts.
        target.add('.'.join(label.encode('idna').decode('ascii').lower() for label in rule.split('.')))
    return exact, wildcard, exception


def registrable_domain(host, *, include_private=True, require_known_suffix=False):
    host = ascii_host(host)
    if host is None:
        return None
    labels = host.split('.')
    exact, wildcard, exception = _rules(include_private)
    suffix_length = 0
    for i in range(len(labels)):
        suffix = '.'.join(labels[i:])
        if suffix in exception:
            suffix_length = len(labels)-i-1
            break
        if suffix in exact:
            suffix_length = max(suffix_length, len(labels)-i)
        if i > 0 and suffix in wildcard:
            suffix_length = max(suffix_length, len(labels)-i+1)
    if suffix_length == 0:
        return None if require_known_suffix else host
    if len(labels) <= suffix_length:
        return None  # public suffix itself is not a tenant
    return '.'.join(labels[-suffix_length-1:])
