"""Deterministic policy checks and conservative change governance."""
from dataclasses import dataclass, asdict
from hashlib import sha256
import re
from urllib.parse import urlsplit
from .model import HOST

LEVELS = {'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
RULES = {
    'OFC001': ('critical', 'Deprecated implicit or password grant'),
    'OFC002': ('high', 'Authorization code requires S256 PKCE'),
    'OFC003': ('critical', 'Non-exact redirect matching'),
    'OFC004': ('high', 'Invalid or unsafe redirect URI'),
    'OFC005': ('high', 'Redirect host not approved'),
    'OFC006': ('high', 'Public client declares confidential authentication'),
    'OFC007': ('high', 'Confidential client lacks authentication'),
    'OFC008': ('critical', 'Public client uses client credentials grant'),
    'OFC009': ('high', 'Refresh tokens lack declared replay protection'),
    'OFC010': ('high', 'Unapproved scope'),
    'OFC011': ('high', 'Missing or unsafe issuer'),
    'OFC012': ('high', 'Multiple issuers without declared mix-up defense'),
    'OFC013': ('medium', 'Symmetric client authentication; prefer asymmetric'),
    'OFC014': ('high', 'Unsafe or unapproved browser origin'),
    'OFC015': ('high', 'Authorization code without redirect URI'),
    'OFC016': ('high', 'Service client declares interactive behavior'),
    'OFC017': ('high', 'No grant declared'),
    'OFC018': ('medium', 'Redirect or origin without interactive grant'),
    'OFC019': ('high', 'Refresh grant without an initial interactive grant'),
    'OFC020': ('high', 'Browser origin declared by non-browser client'),
    'OFD001': ('high', 'New client requires baseline approval'),
    'OFD002': ('medium', 'Client removed; review dependency impact'),
    'OFD003': ('high', 'Security-sensitive scalar changed'),
    'OFD004': ('high', 'Security-sensitive set expanded'),
    'OFD005': ('medium', 'Security-sensitive set reduced'),
}

@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    client: str
    field: str
    message: str
    count: int = 1

    def as_dict(self):
        data = asdict(self)
        data['fingerprint'] = sha256(f'{self.rule}\0{self.client}\0{self.field}'.encode()).hexdigest()
        return data


def finding(rule, cid, field, count=1):
    severity, message = RULES[rule]
    return Finding(rule, severity, cid, field, message, count)


def uri_parts(value, *, native_loopback=False, origin=False, issuer=False):
    """Strict profile, not a browser URL parser. No URL is fetched or normalized."""
    if (not value.isascii() or any(ord(c) < 33 or ord(c) > 126 for c in value)
            or any(c in value for c in ('*', '\\', '#', '@'))
            or re.search(r'%(?![0-9a-fA-F]{2})|%(?:0[0-9a-f]|1[0-9a-f]|7f|2[ef]|5c|40|23|25)', value, re.I)):
        return None
    try:
        p = urlsplit(value)
        host, port = p.hostname, p.port
    except ValueError:
        return None
    if not host or p.username is not None or p.password is not None:
        return None
    if not (value.startswith('https://') or value.startswith('http://')):
        return None
    if port is not None and not 1 <= port <= 65535:
        return None
    if not re.fullmatch(r'(?:[a-z0-9.-]+|\[::1\])(?::[0-9]+)?', p.netloc):
        return None
    if port is None and p.netloc.endswith(':'):
        return None
    if any(seg in ('.', '..') for seg in p.path.split('/')):
        return None
    loop = host in {'127.0.0.1', '::1'}
    if p.scheme == 'http':
        if not (native_loopback and loop and not origin and not issuer and p.path.startswith('/')):
            return None
    elif p.scheme != 'https' or not HOST.fullmatch(host):
        return None
    if origin and (p.path or '?' in value):
        return None
    if issuer and '?' in value:
        return None
    return host, p.scheme


def audit(clients, policy):
    findings = []
    for cid, c in sorted(clients.items()):
        def add(rule, field, count=1):
            findings.append(finding(rule, cid, field, count))
        public = c.kind in {'spa', 'native'}
        grants = set(c.grants)
        if grants & {'implicit', 'password'}:
            add('OFC001', 'grants', len(grants & {'implicit', 'password'}))
        if 'authorization_code' in grants and c.pkce != 'S256':
            add('OFC002', 'pkce')
        if c.redirect_match != 'exact':
            add('OFC003', 'redirect_match')
        bad = outside = 0
        for uri in c.redirects:
            p = uri_parts(uri, native_loopback=public and c.kind == 'native' and policy.allow_native_loopback)
            if p is None:
                bad += 1
            elif p[1] == 'https' and p[0] not in policy.redirect_hosts:
                outside += 1
        if bad: add('OFC004', 'redirects', bad)
        if outside: add('OFC005', 'redirects', outside)
        if public and c.auth_method != 'none': add('OFC006', 'auth_method')
        if not public and c.auth_method == 'none': add('OFC007', 'auth_method')
        if public and 'client_credentials' in grants: add('OFC008', 'grants')
        if 'refresh_token' in grants and c.refresh_protection == 'none': add('OFC009', 'refresh_protection')
        unapproved = set(c.scopes) - set(policy.allowed_scopes)
        if unapproved: add('OFC010', 'scopes', len(unapproved))
        bad = sum(1 for uri in c.issuers if (p := uri_parts(uri, issuer=True)) is None or p[0] not in policy.issuer_hosts)
        if not c.issuers or bad: add('OFC011', 'issuers', max(1, bad))
        if len(c.issuers) > 1 and c.mixup_defense == 'none': add('OFC012', 'mixup_defense')
        if c.auth_method in {'client_secret_basic', 'client_secret_post'}: add('OFC013', 'auth_method')
        bad = sum(1 for uri in c.origins if (p := uri_parts(uri, origin=True)) is None or p[0] not in policy.redirect_hosts)
        if bad: add('OFC014', 'origins', bad)
        if 'authorization_code' in grants and not c.redirects: add('OFC015', 'redirects')
        interactive = grants & {'authorization_code', 'implicit', 'password', 'device_code'}
        if c.kind == 'service' and (interactive or c.redirects or c.origins): add('OFC016', 'kind')
        if not grants: add('OFC017', 'grants')
        if (c.redirects or c.origins) and not grants & {'authorization_code', 'implicit'}: add('OFC018', 'redirects')
        if 'refresh_token' in grants and not interactive: add('OFC019', 'grants')
        if c.origins and c.kind not in {'spa', 'web'}: add('OFC020', 'origins')
    return findings


def compare(baseline, candidate):
    findings = []
    for cid in sorted(set(baseline) | set(candidate)):
        if cid not in baseline:
            findings.append(finding('OFD001', cid, 'client'))
        elif cid not in candidate:
            findings.append(finding('OFD002', cid, 'client'))
        else:
            a, b = baseline[cid], candidate[cid]
            for field in ('kind', 'auth_method', 'pkce', 'redirect_match', 'refresh_protection', 'mixup_defense'):
                if getattr(a, field) != getattr(b, field): findings.append(finding('OFD003', cid, field))
            for field in ('grants', 'redirects', 'origins', 'scopes', 'issuers'):
                old, new = set(getattr(a, field)), set(getattr(b, field))
                if new - old: findings.append(finding('OFD004', cid, field, len(new - old)))
                if old - new: findings.append(finding('OFD005', cid, field, len(old - new)))
    return findings


def ordered(findings):
    return sorted(findings, key=lambda f: (-LEVELS[f.severity], f.client, f.rule, f.field))
