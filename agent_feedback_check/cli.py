"""Command line entry point."""
import argparse
from pathlib import Path
import sys
from . import feedback, registration, schema, summary

def validate(text: str) -> list[registration.Finding]:
    bundle = schema.parse(text)
    reg, domains = registration.check(bundle)
    return reg + domains + feedback.check(bundle) + summary.check(bundle)

class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.exit(2, f'{self.prog}: {message}\n')

def main() -> int:
    parser = Parser(description='Check a synthetic agent bundle offline.')
    parser.add_argument('file')
    args = parser.parse_args()
    try:
        text = Path(args.file).read_text(encoding='utf-8')
        findings = validate(text)
    except (OSError, UnicodeError, schema.Invalid, RecursionError, ValueError) as exc:
        print(f'{args.file}: invalid input: {type(exc).__name__}', file=sys.stderr)
        return 2
    for target, check_id, severity, message in findings:
        print(f'{args.file}: {target} {check_id} {severity}: {message}')
    return 1 if any(f[2] == 'error' for f in findings) else 0
