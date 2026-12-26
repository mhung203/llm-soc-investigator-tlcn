"""Interactively store a provider API key in the current user's private config."""

import argparse
import getpass
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from investigation.runtime.shared.api_credentials import credential_path, store_api_key


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--provider', choices=('openai', 'deepseek'), default='openai')
    args = parser.parse_args()
    provider = args.provider
    destination = credential_path(provider)
    if destination.exists():
        answer = input(f'A {provider} key is already stored. Replace it? [y/N] ').strip().lower()
        if answer not in {'y', 'yes'}:
            print('No changes made.')
            return 0
    first = getpass.getpass(f'{provider.title()} API key (input hidden): ').strip()
    second = getpass.getpass('Enter the key again: ').strip()
    if first != second:
        print('The entries did not match; no key was saved.', file=sys.stderr)
        return 1
    try:
        store_api_key(first, provider)
    except (OSError, ValueError) as error:
        print(f'Could not save API key: {error}', file=sys.stderr)
        return 1
    print(f'API key saved with user-only permissions at {destination}. The key was not printed.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
