#!/usr/bin/env python3
"""Lists the JARs a cryptid run analyzed, approximately, one path per line, for the tools here.

The JARs are those the run found bundled in the distribution, which it keeps in its work dir's
bundled/ folder, and the Maven artifacts the SBOM names, from the local Maven repository the run
resolved them into; a JAR in both, the same bytes, is listed once, as the Maven artifact. A JAR the
run resolved from another repository, or skipped, may be listed or not.

Usage: list-jars.py <sbom.json> <work-dir> [<maven-repository>] > jars.txt
"""
import hashlib
import json
import os
import sys
from urllib.parse import unquote


def maven_jars(sbom, repo):
    seen = set()
    stack = list(json.load(open(sbom)).get('components', []))
    while stack:
        c = stack.pop()
        stack.extend(c.get('components', []))
        purl = c.get('purl', '')
        if not purl.startswith('pkg:maven/'):
            continue
        path, _, query = purl[len('pkg:maven/'):].partition('?')
        coords, _, version = path.partition('@')
        group, _, artifact = coords.rpartition('/')
        qualifiers = dict(q.split('=', 1) for q in query.split('&') if '=' in q)
        if qualifiers.get('type', 'jar') != 'jar':
            continue
        classifier = qualifiers.get('classifier')
        name = f"{artifact}-{unquote(version)}{'-' + classifier if classifier else ''}.jar"
        jar = os.path.join(repo, *unquote(group).split('.'), artifact, unquote(version), name)
        if os.path.exists(jar) and jar not in seen:
            seen.add(jar)
            yield jar


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    sbom, work = sys.argv[1], sys.argv[2]
    repo = sys.argv[3] if len(sys.argv) > 3 else os.path.expanduser('~/.m2/repository')
    listed = set()
    for jar in maven_jars(sbom, repo):
        listed.add(sha256(jar))
        print(jar)
    bundled = os.path.join(work, 'bundled')
    if os.path.isdir(bundled):
        for f in sorted(os.listdir(bundled)):
            jar = os.path.join(bundled, f)
            if f.endswith('.jar') and sha256(jar) not in listed:
                print(jar)


if __name__ == '__main__':
    main()
