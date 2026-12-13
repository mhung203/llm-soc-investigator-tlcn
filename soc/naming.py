"""Readable artifact names with compatibility for historical paths."""

import json
import re
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]


def resolve_path(value):
    path = Path(value).expanduser()
    path = path if path.is_absolute() else PROJECT / path
    if path.exists():
        return path.resolve()
    registry = PROJECT / 'soc/path_aliases.json'
    if registry.is_file() and path.is_relative_to(PROJECT):
        relative = path.relative_to(PROJECT).as_posix()
        aliases = json.loads(registry.read_text())['aliases']
        for previous in sorted(aliases, key=len, reverse=True):
            if relative == previous or relative.startswith(previous + '/'):
                destination = PROJECT / (aliases[previous] + relative[len(previous):])
                if destination.exists():
                    return destination.resolve()
    return path.resolve()


def incident_names(incidents):
    counts = {}
    names = {}
    for item in sorted(incidents, key=lambda i: (i['start_time'], i['incident_id'])):
        scenario = item['scenario']
        counts[scenario] = counts.get(scenario, 0) + 1
        names[item['incident_id']] = f"{scenario.replace('_', '-')}-incident-{counts[scenario]:02d}"
    return names


def incident_directory(folder, manifest, selector):
    incidents = manifest['incidents']
    if selector not in incidents:
        matches = [key for key, item in incidents.items() if item.get('folder') == selector]
        if len(matches) != 1:
            raise ValueError('Không tìm thấy incident trong run')
        selector = matches[0]
    name = incidents[selector].get('folder', selector)
    if not re.fullmatch(r'[A-Za-z0-9_-]+', name):
        raise ValueError('Tên thư mục incident không hợp lệ')
    return folder / name


def new_run_directory(root, category):
    """Allocate a readable sequential name, using mkdir for collision safety."""
    root.mkdir(exist_ok=True)
    for number in range(1, 100000):
        path = root / f'{category}-{number:02d}'
        try:
            path.mkdir()
            return path
        except FileExistsError:
            continue
    raise ValueError('Không còn số thứ tự run trong phạm vi hỗ trợ')
