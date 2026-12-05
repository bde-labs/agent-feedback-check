"""Feedback row and index checks."""
from typing import Any
from .registration import Finding

def check(bundle: dict[str, Any]) -> list[Finding]:
    out: list[Finding] = []
    agents = {a['agent_id']: a for a in bundle['agents']}
    groups: dict[tuple[int, str], list[int]] = {}
    def add(target: str, message: str) -> None:
        out.append((target, 'feedback-rows', 'error', message))
    for agent in bundle['agents']:
        if 'agentWallet' in agent['metadata_keys']:
            add(str(agent['agent_id']), 'agentWallet is reserved')
    for row in bundle['feedback']:
        aid, client, index = row['agent_id'], row['client'], row['index']
        target = f'{aid}/{client}#{index}'
        groups.setdefault((aid, client), []).append(index)
        agent = agents.get(aid)
        if agent is None:
            add(target, 'unknown agent')
        if not 0 <= row['value_decimals'] <= 18:
            add(target, 'value decimals out of range')
        if abs(row['value']) > 10**38:
            add(target, 'value out of range')
        if agent is not None and (client == agent['owner'] or client in agent['operators']):
            add(target, 'self feedback is forbidden')
        if index < 1:
            add(target, 'index must be positive')
    for (aid, client), indexes in groups.items():
        counts: dict[int, int] = {}
        for index in indexes:
            counts[index] = counts.get(index, 0) + 1
        for index in sorted(counts):
            if counts[index] > 1:
                add(f'{aid}/{client}#{index}', 'duplicate index')
        next_index = 1
        for index in sorted(x for x in counts if x > 0):
            if index > next_index:
                add(f'{aid}/{client}#{next_index}', f'missing indexes {next_index}..{index - 1}')
            next_index = index + 1
    return out
