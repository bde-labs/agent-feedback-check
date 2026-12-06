# agent-feedback-check

Validate synthetic ERC-8004 agent registration bundles, saved domain proofs, feedback row invariants, and `getSummary` math offline.

[![Checks](https://github.com/bde-labs/agent-feedback-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/agent-feedback-check/actions/workflows/checks.yml) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.10+, zero dependencies):

```sh
# Run without installing. Pass a local JSON bundle.
uvx --from git+https://github.com/bde-labs/agent-feedback-check agent-feedback-check path/to/bundle.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/agent-feedback-check
agent-feedback-check path/to/bundle.json

# Or clone the repository and run the module on the bundled samples
git clone https://github.com/bde-labs/agent-feedback-check.git && cd agent-feedback-check
python3 -B -m agent_feedback_check samples/clean.json
python3 -B -m agent_feedback_check samples/bad.json
bash check
```

A clean run (`samples/clean.json`) prints no findings and exits `0`. A failing bundle (`samples/bad.json`) exits `1` with phase-ordered findings:

```text
samples/bad.json: 1 registration-file error: invalid registration type
samples/bad.json: 1/0x0000000000000000000000000000000000000003#2 feedback-rows error: duplicate index
samples/bad.json: 1/0x0000000000000000000000000000000000000003#1 feedback-rows error: missing indexes 1..1
samples/bad.json: 1 summary-recompute warn: summary[0]: mixed value decimals
samples/bad.json: 1 summary-recompute error: summary[0]: int128 wrap: exact 33333333333333333333333333333333333333333333333333333333, cast -886533759346574857640019685980940971, decimals 18
samples/bad.json: 1 summary-recompute error: summary[0]: stated (3, 0, 18) differs from recomputed (3, -886533759346574857640019685980940971, 18)
```

## Scope and behavior

An offline engineering tool for synthetic data only. Results are not a rating or endorsement of any agent, token, or project.

The tool checks registration data, saved domain proofs, feedback rows, and reported summaries. Findings are printed in phase order. Exit status 0 means no errors, 1 means findings include errors, and 2 means the input or command is invalid. Domain proofs are optional and are never fetched.

Summary math reflects the reference `ReputationRegistryUpgradeable.sol` contract at `b9e466c25074` in `erc-8004/erc-8004-contracts`. ERC-8004 text at `503591a6e80e` is silent on cross-decimal aggregation. The implementation is independent of the contract source.

Prior art: `Pokter-xyz/erc8004-conformance-kit` (MIT). Registration and domain checks are a small offline standard-library subset. Feedback row invariants, `getSummary` recomputation, int128 wrap, and stated-summary verification are the core focus.

## Contributing

Bug reports and synthetic fixtures are welcome. Open an [issue](https://github.com/bde-labs/agent-feedback-check/issues) or start a [discussion](https://github.com/bde-labs/agent-feedback-check/discussions). Run `bash check` from the repository root to verify all tests offline.
