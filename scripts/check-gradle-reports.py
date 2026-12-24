#!/usr/bin/env python3
"""Inventory guard, not a vulnerability scanner. No external runtime modules expected."""
import pathlib
import re
import sys


def check_reports(directory):
    root = pathlib.Path(directory)
    version = (root / 'gradle-version.txt').read_text(encoding='utf-8')
    if re.search(r'(?m)^Gradle 8\.14\.8\s*$', version) is None:
        raise ValueError('Unexpected Gradle version')
    build = (root / 'gradle-build-environment.txt').read_text(encoding='utf-8')
    if 'BUILD SUCCESSFUL' not in build or 'com.android.tools.build:gradle:8.13.2' not in build:
        raise ValueError('Missing successful AGP inventory')
    for name in ('debugRuntimeClasspath', 'releaseRuntimeClasspath'):
        report = (root / (name + '.txt')).read_text(encoding='utf-8')
        if 'BUILD SUCCESSFUL' not in report or re.search(r'(?m)^' + name + r'\b', report) is None:
            raise ValueError('Missing configuration: ' + name)
        # Fail closed if Gradle reports an unresolved component or a nonempty graph.
        if re.search(r'(?im)^\s*(?:\+---|\\---)', report) or 'FAILED' in report or 'No dependencies' not in report:
            raise ValueError('Unexpected runtime dependency or unresolved graph: ' + name)
    if 'FAILED' in build:
        raise ValueError('Unresolved build dependency')
    print('Gradle inventories OK: Gradle 8.14.8; AGP 8.13.2; no external runtime dependencies')


if __name__ == '__main__':
    check_reports(sys.argv[1])
