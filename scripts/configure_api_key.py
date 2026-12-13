"""Interactively store the OpenAI key in the current user's private config."""

import getpass
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from investigation.runtime.shared.api_credentials import credential_path, store_api_key


def main():
    destination = credential_path()
    if destination.exists():
        answer = input('A key is already stored. Replace it? [y/N] ').strip().lower()
        if answer not in {'y', 'yes'}:
            print('No changes made.')
            return 0
    first = getpass.getpass('OpenAI API key (input hidden): ').strip()
    second = getpass.getpass('Enter the key again: ').strip()
    if first != second:
        print('The entries did not match; no key was saved.', file=sys.stderr)
        return 1
    try:
        store_api_key(first)
    except (OSError, ValueError) as error:
        print(f'Could not save API key: {error}', file=sys.stderr)
        return 1
    print(f'API key saved with user-only permissions at {destination}. The key was not printed.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
