"""Select business review inputs from the already recorded edit scope."""
from pathlib import PurePosixPath

from .sast_file_types import file_type


NON_SOURCE_LANGUAGES = frozenset({'dockerfile', 'hcl', 'html', 'json', 'xml', 'yaml'})
BUILD_NAMES = frozenset({'build.gradle', 'build.gradle.kts', 'settings.gradle',
                         'settings.gradle.kts', 'pom.xml'})
NON_IMPLEMENTATION_SUFFIXES = frozenset({'.d.ts', '.d.mts', '.d.cts', '.pyi', '.min.js', '.edn'})


def select_paths(paths, explicit_paths):
    explicit = set(explicit_paths)
    selected = []
    for path in paths:
        capability, suffix = file_type(path)
        if path in explicit or (
                capability and capability.language not in NON_SOURCE_LANGUAGES
                and suffix not in NON_IMPLEMENTATION_SUFFIXES
                and PurePosixPath(path).name.lower() not in BUILD_NAMES):
            selected.append(path)
    return selected


def required_paths(check):
    observed = check['observed_paths']
    if 'business_audit_paths' in check:
        allowed = set(check['business_audit_paths'])
        return [path for path in observed if path in allowed]
    deep = check.get('deep_audit') or {}
    excluded = (set(deep.get('static_only_paths', ()))
                if deep.get('dirty_seq') == check['dirty_seq'] else set())
    return [path for path in observed if path not in excluded]
