"""Strict, bounded input contract; never accepts provider secrets."""
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import re

MAX_BYTES = 2 * 1024 * 1024
MAX_CLIENTS = 500
MAX_ITEMS = 100
ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,79}', re.ASCII)
HOST = re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?', re.ASCII)
GRANTS = {'authorization_code', 'refresh_token', 'client_credentials', 'implicit', 'password', 'device_code'}
AUTH = {'none', 'client_secret_basic', 'client_secret_post', 'private_key_jwt', 'tls_client_auth'}

class InputError(ValueError):
    """Safe error: does not include raw input values."""


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise InputError('duplicate JSON key')
        obj[key] = value
    return obj


def reject_constant(_):
    raise InputError('non-finite JSON number')


def read_json(path):
    try:
        with Path(path).open('rb') as f:
            raw = f.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise InputError('input exceeds 2 MiB')
        doc = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object,
                         parse_constant=reject_constant)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise InputError('cannot read valid UTF-8 JSON input') from exc
    return doc, sha256(raw).hexdigest()


def keys(obj, expected, context):
    if not isinstance(obj, dict) or set(obj) != set(expected):
        raise InputError(f'{context}: missing or unexpected fields')


def enum(value, choices, context):
    if not isinstance(value, str) or value not in choices:
        raise InputError(f'{context}: unsupported value')
    return value


def strings(value, context, choices=None):
    if not isinstance(value, list) or len(value) > MAX_ITEMS:
        raise InputError(f'{context}: expected bounded array')
    if any(not isinstance(v, str) or not v or len(v) > 2048 or
           any(ord(c) < 33 or ord(c) > 126 for c in v) for v in value):
        raise InputError(f'{context}: invalid string')
    if len(set(value)) != len(value):
        raise InputError(f'{context}: duplicate item')
    if choices is not None and not set(value) <= choices:
        raise InputError(f'{context}: unsupported item')
    return tuple(sorted(value))


@dataclass(frozen=True)
class Client:
    id: str
    kind: str
    auth_method: str
    grants: tuple[str, ...]
    redirects: tuple[str, ...]
    origins: tuple[str, ...]
    scopes: tuple[str, ...]
    issuers: tuple[str, ...]
    pkce: str
    redirect_match: str
    refresh_protection: str
    mixup_defense: str


@dataclass(frozen=True)
class Policy:
    redirect_hosts: tuple[str, ...]
    issuer_hosts: tuple[str, ...]
    allowed_scopes: tuple[str, ...]
    allow_native_loopback: bool


def version(doc, fields, context):
    keys(doc, fields, context)
    if type(doc['schema_version']) is not int or doc['schema_version'] != 1:
        raise InputError(f'{context}: unsupported schema version')


def parse_inventory(doc):
    version(doc, {'schema_version', 'clients'}, 'inventory')
    rows = doc['clients']
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_CLIENTS:
        raise InputError('inventory: expected 1 to 500 clients')
    result = {}
    for row in rows:
        keys(row, Client.__dataclass_fields__, 'client')
        cid = row['id']
        if not isinstance(cid, str) or not ID.fullmatch(cid):
            raise InputError('client: invalid identifier')
        if cid in result:
            raise InputError('inventory: duplicate client identifier')
        c = Client(
            cid, enum(row['kind'], {'web', 'spa', 'native', 'service'}, 'kind'),
            enum(row['auth_method'], AUTH, 'auth_method'),
            strings(row['grants'], 'grants', GRANTS),
            strings(row['redirects'], 'redirects'), strings(row['origins'], 'origins'),
            strings(row['scopes'], 'scopes'), strings(row['issuers'], 'issuers'),
            enum(row['pkce'], {'S256', 'plain', 'none'}, 'pkce'),
            enum(row['redirect_match'], {'exact', 'pattern'}, 'redirect_match'),
            enum(row['refresh_protection'], {'rotation', 'sender_constrained', 'none'}, 'refresh_protection'),
            enum(row['mixup_defense'], {'iss', 'distinct_redirect', 'none'}, 'mixup_defense'),
        )
        result[cid] = c
    return result


def parse_policy(doc):
    version(doc, {'schema_version', *Policy.__dataclass_fields__}, 'policy')
    hosts = [strings(doc[k], k) for k in ('redirect_hosts', 'issuer_hosts')]
    if any(not HOST.fullmatch(h) for group in hosts for h in group):
        raise InputError('policy: expected lowercase exact DNS host')
    if type(doc['allow_native_loopback']) is not bool:
        raise InputError('policy: expected boolean loopback flag')
    return Policy(*hosts, strings(doc['allowed_scopes'], 'allowed_scopes'), doc['allow_native_loopback'])
