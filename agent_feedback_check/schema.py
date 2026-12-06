"""Strict parsing of the bundle envelope."""
import json
import re
import sys
from typing import Any

# Bundle integers have no decimal digit limit, including when findings format them.
# Python 3.10 does not have this interpreter setting on all patch releases.
if hasattr(sys, 'set_int_max_str_digits'):
    sys.set_int_max_str_digits(0)

ADDRESS = re.compile(r'^0x[0-9a-fA-F]{40}$')
REGISTRY = re.compile(r'^eip155:[1-9][0-9]*:0x[0-9a-fA-F]{40}$')
UNSIGNED = re.compile(r'^(0|[1-9][0-9]*)$')
SIGNED = re.compile(r'^(0|-?[1-9][0-9]*)$')

class Invalid(ValueError):
    pass

def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in items:
        if key in result:
            raise Invalid('duplicate JSON key')
        result[key] = value
    return result

def constant(value: str) -> None:
    raise Invalid('non-finite JSON number')

def loads(text: str) -> Any:
    try:
        return json.loads(text, object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, RecursionError) as exc:
        raise Invalid('invalid JSON') from exc

def keys(value: Any, required: set[str], optional: set[str] = set()) -> dict[str, Any]:
    if not isinstance(value, dict) or not required <= value.keys() or value.keys() - required - optional:
        raise Invalid('invalid object keys or type')
    return value

def string(value: Any) -> str:
    if not isinstance(value, str):
        raise Invalid('expected string')
    return value

def address(value: Any) -> str:
    if not isinstance(value, str) or not ADDRESS.fullmatch(value):
        raise Invalid('invalid address')
    return value.lower()

def integer(value: Any, unsigned: bool = False) -> int:
    pattern = UNSIGNED if unsigned else SIGNED
    if type(value) is int:
        number = value
    elif isinstance(value, str) and pattern.fullmatch(value):
        try:
            number = int(value)
        except ValueError as exc:
            raise Invalid('invalid integer') from exc
    else:
        raise Invalid('invalid integer')
    if unsigned and number < 0:
        raise Invalid('invalid unsigned integer')
    return number

def agent_id(value: Any) -> int:
    number = integer(value, True)
    if number >= 1 << 256:
        raise Invalid('invalid agent id')
    return number

def decimals(value: Any) -> int:
    if type(value) is not int:
        raise Invalid('invalid decimals')
    return value

def array(value: Any) -> list[Any]:
    if not isinstance(value, list):
        raise Invalid('expected list')
    return value

def parse(text: str) -> dict[str, Any]:
    root = keys(loads(text), {'chain', 'identity_registry', 'agents', 'feedback', 'stated_summaries'})
    chain = string(root['chain'])
    if not re.fullmatch(r'eip155:[1-9][0-9]*', chain):
        raise Invalid('invalid chain')
    result: dict[str, Any] = {'chain': chain, 'identity_registry': address(root['identity_registry']), 'agents': [], 'feedback': [], 'stated_summaries': []}
    seen = set()
    for item in array(root['agents']):
        a = keys(item, {'agent_id', 'owner', 'agent_uri'}, {'operators', 'registration', 'metadata_keys', 'well_known'})
        aid = agent_id(a['agent_id'])
        if aid in seen:
            raise Invalid('duplicate agent id')
        seen.add(aid)
        wk = a.get('well_known', {})
        if not isinstance(wk, dict):
            raise Invalid('invalid well-known hosts')
        hosts: dict[str, Any] = {}
        for host, proof in wk.items():
            if not isinstance(host, str) or not host or host.lower() in hosts:
                raise Invalid('invalid well-known host')
            hosts[host.lower()] = proof
        result['agents'].append({'agent_id': aid, 'owner': address(a['owner']), 'agent_uri': string(a['agent_uri']), 'operators': [address(x) for x in array(a.get('operators', []))], 'registration': a.get('registration'), 'metadata_keys': [string(x) for x in array(a.get('metadata_keys', []))], 'well_known': hosts})
    for item in array(root['feedback']):
        f = keys(item, {'agent_id', 'client', 'index', 'value', 'value_decimals'}, {'tag1', 'tag2', 'revoked'})
        revoked = f.get('revoked', False)
        if type(revoked) is not bool:
            raise Invalid('invalid revoked flag')
        result['feedback'].append({'agent_id': agent_id(f['agent_id']), 'client': address(f['client']), 'index': integer(f['index']), 'value': integer(f['value']), 'value_decimals': decimals(f['value_decimals']), 'tag1': string(f.get('tag1', '')), 'tag2': string(f.get('tag2', '')), 'revoked': revoked})
    for item in array(root['stated_summaries']):
        s = keys(item, {'agent_id', 'clients', 'count', 'summary_value', 'summary_decimals'}, {'tag1', 'tag2'})
        result['stated_summaries'].append({'agent_id': agent_id(s['agent_id']), 'clients': [address(x) for x in array(s['clients'])], 'count': integer(s['count'], True), 'summary_value': integer(s['summary_value']), 'summary_decimals': decimals(s['summary_decimals']), 'tag1': string(s.get('tag1', '')), 'tag2': string(s.get('tag2', ''))})
    return result
