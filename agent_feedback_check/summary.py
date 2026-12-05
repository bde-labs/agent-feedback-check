"""Integer-only reference summary calculation."""
from typing import Any
from .registration import Finding

def trunc_div(a: int, b: int) -> int:
    return a // b if a >= 0 else -((-a) // b)

def check(bundle: dict[str, Any]) -> list[Finding]:
    out: list[Finding] = []
    agents = {a['agent_id'] for a in bundle['agents']}
    groups: dict[tuple[int, str], list[dict[str, Any]]] = {}
    for row in bundle['feedback']:
        groups.setdefault((row['agent_id'], row['client']), []).append(row)
    for rows in groups.values():
        rows.sort(key=lambda row: row['index'])
    for i, stated in enumerate(bundle['stated_summaries']):
        target = str(stated['agent_id'])
        def add(severity: str, message: str) -> None:
            out.append((target, 'summary-recompute', severity, f'summary[{i}]: {message}'))
        if stated['agent_id'] not in agents:
            add('error', 'unknown agent')
        if not 0 <= stated['summary_decimals'] <= 18:
            add('error', 'summary decimals out of range')
        clients = stated['clients']
        if not clients:
            add('error', 'clients must be non-empty')
            continue
        if len(set(clients)) != len(clients):
            add('warn', 'duplicate clients')
        selected = [row for client in clients for row in groups.get((stated['agent_id'], client), []) if not row['revoked'] and 0 <= row['value_decimals'] <= 18 and (not stated['tag1'] or row['tag1'] == stated['tag1']) and (not stated['tag2'] or row['tag2'] == stated['tag2'])]
        count = len(selected)
        cast_value = mode = 0
        if count:
            frequencies = [0] * 19
            for row in selected:
                frequencies[row['value_decimals']] += 1
            if sum(n > 0 for n in frequencies) > 1:
                add('warn', 'mixed value decimals')
            if not stated['tag1'] and len({row['tag1'] for row in selected}) > 1:
                add('warn', 'mixed tag1 values')
            mode = max(range(19), key=lambda d: frequencies[d])
            total = sum(row['value'] * 10**(18 - row['value_decimals']) for row in selected)
            exact = trunc_div(trunc_div(total, count), 10**(18 - mode))
            unsigned = exact & ((1 << 128) - 1)
            cast_value = unsigned - (1 << 128) if unsigned >= 1 << 127 else unsigned
            if exact < -(1 << 127) or exact > (1 << 127) - 1:
                add('error', f'int128 wrap: exact {exact}, cast {cast_value}, decimals {mode}')
        actual = (count, cast_value, mode)
        claimed = (stated['count'], stated['summary_value'], stated['summary_decimals'])
        if claimed != actual:
            add('error', f'stated {claimed} differs from recomputed {actual}')
    return out
