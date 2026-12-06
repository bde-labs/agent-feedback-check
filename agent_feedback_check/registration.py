"""Registration and saved domain proof checks."""
import base64
import binascii
from typing import Any
from urllib.parse import unquote, urlsplit
from .schema import Invalid, REGISTRY, agent_id, loads

TYPE = 'https://eips.ethereum.org/EIPS/eip-8004#registration-v1'
Finding = tuple[str, str, str, str]

def same(a: Any, b: Any) -> bool:
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(same(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))
    return a == b

def entry(value: Any) -> tuple[int, str] | None:
    if not isinstance(value, dict):
        return None
    try:
        aid = agent_id(value.get('agentId'))
    except Invalid:
        return None
    registry = value.get('agentRegistry')
    if not isinstance(registry, str) or not REGISTRY.fullmatch(registry):
        return None
    return aid, registry.lower()

def host(url: Any) -> str | None:
    if not isinstance(url, str):
        return None
    try:
        parts = urlsplit(url)
        return parts.hostname.lower() if parts.scheme.lower() == 'https' and parts.hostname else None
    except ValueError:
        return None

def check(bundle: dict[str, Any]) -> tuple[list[Finding], list[Finding]]:
    findings: list[Finding] = []
    domains: list[Finding] = []
    expected = (bundle['chain'] + ':' + bundle['identity_registry']).lower()
    for agent in bundle['agents']:
        target = str(agent['agent_id'])
        def add(severity: str, message: str) -> None:
            findings.append((target, 'registration-file', severity, message))
        uri, fallback = agent['agent_uri'], agent['registration']
        effective = fallback if isinstance(fallback, dict) else None
        if uri.startswith('data:'):
            decoded = None
            if uri.startswith('data:application/json;base64,') or uri.startswith('data:application/json,'):
                encoded = uri.startswith('data:application/json;base64,')
                payload = uri.split(',', 1)[1]
                if not encoded:
                    add('warn', 'SHOULD use base64 encoding')
                try:
                    raw = base64.b64decode(payload.encode('ascii'), validate=True).decode('utf-8') if encoded else unquote(payload, errors='strict')
                    decoded = loads(raw)
                    if not isinstance(decoded, dict):
                        raise Invalid('registration must be an object')
                except (ValueError, UnicodeError, binascii.Error):
                    decoded = None
                    add('error', 'invalid data URI registration')
                if decoded is not None:
                    if fallback is not None and not same(decoded, fallback):
                        add('error', 'data URI and registration differ')
                    effective = decoded
            else:
                add('error', 'unsupported data URI')
        elif effective is None:
            add('error', 'registration must be an object')
        if effective is None:
            continue
        if effective.get('type') != TYPE:
            add('error', 'invalid registration type')
        for field in ('name', 'description', 'image'):
            v = effective.get(field)
            if not isinstance(v, str) or not v.strip():
                add('warn', field + ' must be non-empty')
        services = effective.get('services')
        if services is None and 'services' not in effective:
            add('warn', 'services missing')
        elif not isinstance(services, list):
            add('error', 'services must be a list')
        else:
            for service in services:
                if not isinstance(service, dict):
                    add('error', 'service must be an object')
                    continue
                for field in ('name', 'endpoint'):
                    v = service.get(field)
                    if not isinstance(v, str) or not v.strip():
                        add('error', 'service ' + field + ' must be non-empty')
                version = service.get('version')
                if version is None or (isinstance(version, str) and not version.strip()):
                    add('info', 'service version missing')
                elif not isinstance(version, str):
                    add('error', 'service version must be a string')
        registrations = effective.get('registrations')
        if 'registrations' not in effective:
            add('warn', 'registrations missing; no matching registration')
        elif not isinstance(registrations, list):
            add('error', 'registrations must be a list')
        else:
            matched = False
            for item in registrations:
                parsed = entry(item)
                if parsed is None:
                    add('error', 'invalid registration entry')
                elif parsed[1] == expected:
                    if parsed[0] == agent['agent_id']:
                        matched = True
                    else:
                        add('error', 'registration agent id differs')
            if not matched:
                add('warn', 'no matching registration')
        trust = effective.get('supportedTrust')
        if trust is None or trust == []:
            add('info', 'discovery only')
        elif not isinstance(trust, list) or any(not isinstance(x, str) or not x.strip() for x in trust):
            add('error', 'supportedTrust must contain non-empty strings')
        if isinstance(services, list):
            seen = set()
            for service in services:
                domain = host(service.get('endpoint')) if isinstance(service, dict) else None
                if not domain or domain in seen:
                    continue
                seen.add(domain)
                if domain == host(uri):
                    domains.append((target, 'well-known-match', 'info', domain + ': verification not needed'))
                elif domain in agent['well_known']:
                    proof = agent['well_known'][domain]
                    regs = proof.get('registrations') if isinstance(proof, dict) else None
                    if not isinstance(regs, list) or not regs:
                        domains.append((target, 'well-known-match', 'warn', domain + ': registrations missing or invalid'))
                    elif not any(entry(x) == (agent['agent_id'], expected) for x in regs):
                        domains.append((target, 'well-known-match', 'warn', domain + ': no matching registration'))
    return findings, domains
