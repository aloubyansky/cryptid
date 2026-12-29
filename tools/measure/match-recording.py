#!/usr/bin/env python3
"""Matches the requests an application made of the JDK's security services with its CBOM.

    match-recording.py <events.json> <cbom.json> [--all]

events.json is what `jfr print --json --stack-depth 512 --events jdk.SecurityProviderService` prints of
a recording, see record-keycloak.py. See docs/quality-plan.md for what this shows and what it can't.

A request is direct if code outside the JDK called the service's getInstance or constructor, and
indirect if the JDK made it on the way, e.g. verifying a signed JAR or in a TLS handshake: an indirect
one isn't matched, but listed by the JDK's method the application called: most belong to a use already
reported, e.g. a handshake to its SSLContext, others are uses of an API without a spec, e.g. of
X509Certificate.verify. A direct request is looked up by class,
method and line in the frames of its stack: at the call, or at a caller, where the CBOM reports a value chosen there. One not on the stack has to be looked at by hand: the
reached places with its name are listed, those in a method on the stack first.
"""
import collections, json, re, sys

JDK = ('java.', 'javax.', 'sun.', 'jdk.', 'com.sun.', 'org.jcp.xml.dsig.')
# services the CBOM has no assets for: containers and factories of key material, and parsers
UNCOVERED = {'KeyStore', 'KeyManagerFactory', 'TrustManagerFactory', 'CertificateFactory', 'CertPathValidator', 'XMLSignatureFactory',
             'KeyInfoFactory', 'TransformService'}
DIGEST = r'(MD2|MD4|MD5|SHA-?3-\d+|SHA-?\d+(?:/\d+)?|RIPEMD-?\d+|SHA)'


def digest(name):
    n = name.upper()
    if n in ('SHA', 'SHA1', 'SHA-1'):
        return 'SHA-1'
    return re.sub(r'^SHA-?(\d{3})', r'SHA-\1', n)


def expected(kind, name):
    """A pattern of the names a correct CBOM has for a request."""
    n = name.upper()
    size = r'(-\d+)?'
    if kind == 'MessageDigest':
        return re.escape(digest(n))
    if kind == 'Mac' and (m := re.fullmatch(r'HMAC-?' + DIGEST, n)):
        return 'HMAC-' + re.escape(digest(m.group(1)))
    if kind == 'Signature':
        if m := re.fullmatch(DIGEST + r'WITH(RSA|ECDSA|DSA)(ANDMGF1)?', n):
            d, k = digest(m.group(1)), m.group(2)
            if k == 'RSA':
                return (r'(RSA-PSS|RSASSA-PSS).*' if m.group(3) else r'RSA(-PKCS1-1\.5)?-') + ('' if m.group(3) else re.escape(d))
            return f'{k}(-\\d+)?-{re.escape(d)}'
        return {'RSASSA-PSS': 'RSA-PSS.*'}.get(n, '(?i:' + re.escape(name) + ')|EdDSA')
    if kind == 'Cipher':
        parts = n.split('/')
        alg = {'DESEDE': '(3DES|DESede)', 'ARCFOUR': '(RC4|ARCFOUR)'}.get(parts[0], re.escape(parts[0]))
        return f'(?i:{alg}{size}' + (f'-{re.escape(parts[1])}.*' if len(parts) > 1 and parts[1] != 'ECB' else '.*') + ')'
    if kind in ('KeyPairGenerator', 'KeyFactory', 'KeyGenerator', 'SecretKeyFactory', 'KeyAgreement'):
        return f'(?i:(.*@)?({re.escape(name)}|EC|EdDSA|ECDH)({size}|-.*))' if n in ('EC', 'EDDSA', 'XDH', 'ECDH', 'ED25519') \
            else f'(?i:(.*@)?{re.escape(name)}.*)'
    if kind == 'SecureRandom':
        return '.*'
    if kind == 'SSLContext':
        return 'TLS.*'
    return re.escape(name)


events = [e['values'] for e in json.load(open(sys.argv[1]))['recording']['events'] if e['type'] == 'jdk.SecurityProviderService']
bom = json.load(open(sys.argv[2]))
at = collections.defaultdict(list)
for c in bom['components']:
    if c.get('type') != 'cryptographic-asset':
        continue
    reached = {p['value'].split(' ')[0] for p in c.get('properties', []) if p['name'] == 'cryptid:reached'}
    primitive = c.get('cryptoProperties', {}).get('algorithmProperties', {}).get('primitive', '')
    for o in c['evidence']['occurrences']:
        owner, _, method = o.get('symbol', '').partition('#')
        at[owner, method.split('(')[0], o.get('line')].append((c['name'], o['bom-ref'] in reached, primitive))


def key(f):
    line = f['lineNumber']
    return f['method']['type']['name'].replace('/', '.'), f['method']['name'], line if line and line > 0 else None


direct, indirect, other = {}, collections.defaultdict(collections.Counter), 0
for v in events:
    frames = v['stackTrace']['frames'] if v['stackTrace'] else []
    if all(key(f)[0].startswith(JDK) for f in frames):
        other += 1
        continue
    # from the service's own getInstance outwards: a provider's getService, e.g. Bouncy Castle's, may be inside it
    e = next((i for i, f in enumerate(frames) if key(f)[0].rsplit('.', 1)[-1] == v['type']
              and key(f)[1] in ('getInstance', '<init>', 'getInstanceStrong', 'getDefault')), None)
    i = e
    while i is not None and i < len(frames) and key(frames[i])[0] == key(frames[e])[0]:
        i += 1
    if i is None or i == len(frames) or key(frames[i])[0].startswith(JDK):
        # the application's frame outside the service's own, and the JDK's method it called
        start = i if i is not None and i < len(frames) else 0
        a = next((j for j in range(max(start, 1), len(frames)) if not key(frames[j])[0].startswith(JDK)), None)
        if a is None:
            a = next(j for j in range(1, len(frames)) if not key(frames[j])[0].startswith(JDK))
        called, caller = key(frames[a - 1]), key(frames[a])
        indirect[called[0] + '.' + called[1], f'{caller[0]}.{caller[1]}:{caller[2]}'][v['type'] + ' ' + v['algorithm']] += 1
        continue
    stack = [key(f) for f in frames[i:] if not key(f)[0].startswith(JDK)]
    r = direct.setdefault((v['type'], v['algorithm'], stack[0]), [0, [], v['provider']])
    r[0] += 1
    if stack not in r[1]:
        r[1].append(stack)

outcome = collections.defaultdict(list)
for (kind, name, site), (count, stacks, provider) in sorted(direct.items(), key=str):
    pattern = re.compile(expected(kind, name))
    results = collections.Counter()
    seen = {}
    for stack in stacks:
        hits = [(f, a) for f in stack for a in at.get(f, ()) if pattern.fullmatch(a[0]) and (kind != 'SecureRandom' or a[2] == 'drbg')]
        here = [a for a in at.get(stack[0], ())]
        if hits:
            r = 'found' if any(a[1] for _, a in hits) else 'found, marked not reached'
            seen[r] = sorted({f'{a[0]} at {f[0].rsplit(".", 1)[-1]}:{f[2]}' for f, a in hits})
        elif any(a[0] == 'unknown' or a[0].endswith('@unknown') for a in here):
            r = 'unknown only'
        elif here:
            r = 'other names only'
            seen[r] = sorted({a[0] for a in here})
        elif kind in UNCOVERED:
            r = 'service not covered'
        else:
            # e.g. chosen by a factory that has returned, or at another line of a method on the stack
            r = 'not on the stack'
            methods = {f[:2] for f in stack}
            seen[r] = sorted({f'{a[0]} at {f[0].rsplit(".", 1)[-1]}:{f[2]}{"" if f[:2] not in methods else " (same method)"}'
                              for f, aa in at.items() for a in aa if a[1] and pattern.fullmatch(a[0])},
                             key=lambda n: ('(same method)' not in n, n))
        results[r] += 1
    for r, n in results.items():
        outcome[r].append((kind, name, site, provider, count, n, len(stacks), seen.get(r, [])))

print(f'{len(events)} requests: {sum(r[0] for r in direct.values())} direct, {sum(sum(c.values()) for c in indirect.values())} made by the JDK'
      f' itself for an application, {other} without a frame outside the JDK')
print(f'{len(direct)} distinct direct requests (service, name, calling line); one counts under each outcome its stacks have\n')
for r in ('found', 'found, marked not reached', 'unknown only', 'other names only', 'not on the stack', 'service not covered'):
    print(f'{r}: {len(outcome[r])}')
for r in ('found, marked not reached', 'unknown only', 'other names only', 'not on the stack', 'service not covered') + (('found',) if '--all' in sys.argv else ()):
    print(f'\n== {r}')
    for kind, name, site, provider, count, n, of, names in outcome[r]:
        print(f'  {kind} {name} [{provider}] {site[0]}.{site[1]}:{site[2]}  stacks {n}/{of}' + (f'  CBOM: {"; ".join(names[:6])}' if names else ''))

print('\n== made by the JDK, by the method called')
methods = collections.defaultdict(list)
for (called, caller), names in indirect.items():
    methods[called].append((caller, names))
for called, callers in sorted(methods.items(), key=lambda m: -sum(sum(n.values()) for _, n in m[1])):
    names = sum((n for _, n in callers), collections.Counter())
    print(f'  {called}  {sum(names.values())}: {", ".join(n for n, _ in names.most_common(6))}'
          + (f' and {len(names) - 6} more' if len(names) > 6 else ''))
    for caller, n in sorted(callers, key=lambda c: (-sum(c[1].values()), c[0])):
        print(f'    {caller}  {sum(n.values())}')
