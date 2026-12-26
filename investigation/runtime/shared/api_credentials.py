"""Load an API credential from the environment or a private user config file."""

import os
import stat
from pathlib import Path


class CredentialStoreError(ValueError):
    """Stored credential is present but cannot be read safely."""


SUPPORTED_PROVIDERS = {
    'openai': 'OPENAI_API_KEY',
    'deepseek': 'DEEPSEEK_API_KEY',
}


def _validate_provider(provider):
    if provider not in SUPPORTED_PROVIDERS:
        raise ValueError(f'Unsupported API provider: {provider}')


def credential_path(provider='openai'):
    _validate_provider(provider)
    config_home = Path(os.environ.get('XDG_CONFIG_HOME', Path.home() / '.config')).expanduser()
    return config_home / 'llm-soc' / f'{provider}_api_key'


def _assert_outside_project(path):
    project = Path(__file__).resolve().parents[3]
    if path.resolve().is_relative_to(project):
        raise CredentialStoreError('API key must be stored outside the project directory.')


def _check_private(info, *, directory=False):
    valid_type = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if not valid_type or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise CredentialStoreError('API key file/config directory has unsafe type, owner, or permissions. Run scripts/configure_api_key.py to repair it.')


def get_api_key(provider='openai'):
    """Return a provider key from its environment variable or private file."""
    _validate_provider(provider)
    value = os.environ.get(SUPPORTED_PROVIDERS[provider], '').strip()
    if value:
        return value

    path = credential_path(provider)
    directory = path.parent
    directory_fd = None
    file_fd = None
    try:
        _assert_outside_project(directory)
        directory_fd = os.open(directory, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0) |
                               getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0))
        _check_private(os.fstat(directory_fd), directory=True)
        file_fd = os.open(path.name,
                          os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0),
                          dir_fd=directory_fd)
        _check_private(os.fstat(file_fd))
        chunks = []
        remaining = 16385
        while remaining:
            chunk = os.read(file_fd, min(4096, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b''.join(chunks)
        if len(raw) > 16384:
            raise CredentialStoreError('Stored API key file is unexpectedly large.')
        value = raw.decode('utf-8').strip()
        if not value or '\n' in value or '\r' in value:
            if value:
                raise CredentialStoreError('Stored API key must occupy one line.')
            return ''
        return value
    except FileNotFoundError:
        return ''
    except (OSError, UnicodeError) as error:
        raise CredentialStoreError('Could not safely read stored API key. Run scripts/configure_api_key.py.') from error
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if directory_fd is not None:
            os.close(directory_fd)


def api_key_status(provider='openai'):
    """Return a UI-safe availability flag and non-secret configuration error."""
    try:
        return bool(get_api_key(provider)), None
    except CredentialStoreError as error:
        return False, str(error)


def store_api_key(value, provider='openai'):
    """Atomically save a provider key in a user-only config file."""
    _validate_provider(provider)
    value = value.strip() if isinstance(value, str) else ''
    if not value or '\n' in value or '\r' in value:
        raise CredentialStoreError('API key must be nonempty and fit on one line.')

    path = credential_path(provider)
    directory = path.parent
    _assert_outside_project(directory)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    if directory.is_symlink():
        raise CredentialStoreError('API key config directory must not be a symlink.')
    directory_info = directory.stat(follow_symlinks=False)
    if not stat.S_ISDIR(directory_info.st_mode) or directory_info.st_uid != os.getuid():
        raise CredentialStoreError('API key config directory must belong to the current user.')
    os.chmod(directory, 0o700)

    destination = path
    if destination.is_symlink():
        raise CredentialStoreError('Existing API key path is a symlink; remove it manually before configuring a key.')
    if destination.exists():
        existing = destination.stat(follow_symlinks=False)
        if not stat.S_ISREG(existing.st_mode) or existing.st_uid != os.getuid():
            raise CredentialStoreError('Existing API key path must be a regular file owned by the current user.')

    temporary = directory / f'.{provider}_api_key.tmp-{os.getpid()}'
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0)
    descriptor = os.open(temporary, flags, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
            descriptor = -1
            stream.write(value + '\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
        os.chmod(destination, 0o600)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
