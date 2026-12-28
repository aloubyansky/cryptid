#!/usr/bin/env python3
"""Records the security services Keycloak asks the JDK for while it runs through the scenarios below.

    record-keycloak.py <unpacked keycloak directory> <output directory> <JDK home>

Writes recording.jfr and scenarios.txt, what was done and how it ended. See docs/quality-plan.md.
The server is this script's own: bound to localhost, with a password made for the run and a
database inside the unpacked directory. It is stopped at the end.
"""
import base64, hashlib, hmac, http.cookiejar, json, os, re, secrets, signal, ssl, subprocess, sys, time
import html, urllib.error, urllib.parse, urllib.request

home, out, jdk = (os.path.abspath(a) for a in sys.argv[1:4])
if os.path.exists(os.path.join(home, 'data', 'h2')):
    sys.exit(f'{home} has a database already: unpack Keycloak anew for each recording')
os.makedirs(out, exist_ok=True)
HTTP, HTTPS = 18080, 18443
BASE = f'http://127.0.0.1:{HTTP}'
password = secrets.token_urlsafe(18)
done = []

JFC = '''<?xml version="1.0" encoding="UTF-8"?>
<configuration version="2.0">
  <event name="jdk.SecurityProviderService"><setting name="enabled">true</setting><setting name="stackTrace">true</setting></event>
  <event name="jdk.TLSHandshake"><setting name="enabled">true</setting><setting name="stackTrace">true</setting></event>
</configuration>
'''


def call(method, path, data=None, token=None, form=False, opener=None, headers=None, raw=False):
    body = None
    h = dict(headers or {})
    if data is not None:
        body = (urllib.parse.urlencode(data) if form else json.dumps(data)).encode()
        h['Content-Type'] = 'application/x-www-form-urlencoded' if form else 'application/json'
    if token:
        h['Authorization'] = 'Bearer ' + token
    req = urllib.request.Request(path if path.startswith('http') else BASE + path, body, h, method=method)
    with (opener.open if opener else urllib.request.urlopen)(req, timeout=60) as r:
        text = r.read().decode()
        return text if raw or not text else json.loads(text)


def scenario(name, action):
    try:
        result = action()
        done.append(f'ok      {name}')
        return result
    except urllib.error.HTTPError as e:
        done.append(f'FAILED  {name}: {e.code} {e.read().decode()[:200]}')
    except Exception as e:
        done.append(f'FAILED  {name}: {type(e).__name__} {e}')


def token(realm, **form):
    return call('POST', f'/realms/{realm}/protocol/openid-connect/token', form, form=True)


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode()


def scenarios():
    admin = scenario('admin login', lambda: token('master', grant_type='password', client_id='admin-cli',
                                                 username='admin', password=password))
    def adm(method, path, data=None):
        # the admin's token is short-lived
        t = token('master', grant_type='password', client_id='admin-cli', username='admin', password=password)
        return call(method, '/admin' + path, data, t['access_token'])
    scenario('realm created', lambda: adm('POST', '/realms', {'realm': 'demo', 'enabled': True}))
    scenario('user with a password created', lambda: adm('POST', '/realms/demo/users', {
        'username': 'ann', 'enabled': True, 'email': 'ann@example.org', 'emailVerified': True, 'firstName': 'Ann',
        'lastName': 'Lee', 'credentials': [{'type': 'password', 'value': password, 'temporary': False}]}))
    client = {'clientId': 'app', 'enabled': True, 'secret': password, 'publicClient': False,
              'directAccessGrantsEnabled': True, 'serviceAccountsEnabled': True,
              # a client may introspect only the tokens meant for it
              'protocolMappers': [{'name': 'audience', 'protocol': 'openid-connect',
                                   'protocolMapper': 'oidc-audience-mapper',
                                   'config': {'included.client.audience': 'app', 'access.token.claim': 'true',
                                              'introspection.token.claim': 'true'}}]}
    scenario('confidential client created', lambda: adm('POST', '/realms/demo/clients', client))
    cid = scenario('client read', lambda: adm('GET', '/realms/demo/clients?clientId=app'))[0]['id']

    for alg in ('RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'EdDSA', 'HS256', 'HS384',
                'HS512'):
        def run(alg=alg):
            adm('PUT', f'/realms/demo/clients/{cid}', {**client, 'id': cid, 'attributes': {
                'access.token.signed.response.alg': alg, 'id.token.signed.response.alg': alg,
                'user.info.response.signature.alg': alg}})
            t = token('demo', grant_type='password', client_id='app', client_secret=password, username='ann',
                      password=password, scope='openid')
            head = json.loads(base64.urlsafe_b64decode(t['access_token'].split('.')[0] + '=='))
            assert head['alg'] == alg, head
            call('GET', '/realms/demo/protocol/openid-connect/userinfo', token=t['access_token'], raw=True)
            i = call('POST', '/realms/demo/protocol/openid-connect/token/introspect',
                     {'token': t['access_token'], 'client_id': 'app', 'client_secret': password}, form=True)
            assert i['active'], i
            token('demo', grant_type='refresh_token', client_id='app', client_secret=password,
                  refresh_token=t['refresh_token'])
        scenario(f'tokens signed, verified, introspected and refreshed with {alg}', run)

    scenario('client credentials', lambda: token('demo', grant_type='client_credentials', client_id='app',
                                                 client_secret=password))

    def client_jwt():
        adm('PUT', f'/realms/demo/clients/{cid}', {**client, 'id': cid, 'clientAuthenticatorType': 'client-secret-jwt'})
        now = int(time.time())
        p = b64(json.dumps({'alg': 'HS256'}).encode()) + '.' + b64(json.dumps({
            'iss': 'app', 'sub': 'app', 'aud': BASE + '/realms/demo', 'jti': secrets.token_hex(8), 'iat': now,
            'exp': now + 60}).encode())
        jwt = p + '.' + b64(hmac.new(password.encode(), p.encode(), hashlib.sha256).digest())
        token('demo', grant_type='client_credentials', client_id='app', client_assertion=jwt,
              client_assertion_type='urn:ietf:params:oauth:client-assertion-type:jwt-bearer')
    scenario('client authenticated with a JWT signed with its secret', client_jwt)
    scenario('public keys published', lambda: call('GET', '/realms/demo/protocol/openid-connect/certs'))
    scenario('SAML metadata, signed', lambda: call('GET', '/realms/demo/protocol/saml/descriptor', raw=True))

    def saml(encrypt):
        name = 'saml-enc' if encrypt else 'saml'
        attributes = {'saml.assertion.signature': 'true', 'saml.server.signature': 'true',
                      'saml.signature.algorithm': 'RSA_SHA256', 'saml.client.signature': 'false',
                      'saml.authnstatement': 'true', 'saml.force.post.binding': 'true',
                      'saml_idp_initiated_sso_url_name': name, 'saml_assertion_consumer_url_post': 'http://127.0.0.1:1/acs'}
        if encrypt:
            keys = call('GET', '/realms/demo/protocol/openid-connect/certs')['keys']
            attributes |= {'saml.encrypt': 'true',
                           'saml.encryption.certificate': next(k['x5c'][0] for k in keys if k['kty'] == 'RSA' and k.get('x5c'))}
        adm('POST', '/realms/demo/clients', {'clientId': name, 'protocol': 'saml', 'enabled': True,
                                             'redirectUris': ['http://127.0.0.1:1/*'], 'attributes': attributes})
        o = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar(
            http.cookiejar.DefaultCookiePolicy(secure_protocols=('http', 'https')))))
        page = call('GET', f'/realms/demo/protocol/saml/clients/{name}', opener=o, raw=True)
        action = html.unescape(re.search(r'action="([^"]+login-actions[^"]+)"', page).group(1))
        page = call('POST', action, {'username': 'ann', 'password': password}, form=True, opener=o, raw=True)
        assert 'SAMLResponse' in page, page[:200]
        response = base64.b64decode(html.unescape(re.search(r'name="SAMLResponse"[^>]*value="([^"]+)"', page, re.I).group(1)))
        assert (b'EncryptedAssertion' in response) == encrypt and b'SignatureValue' in response
    scenario('SAML login in a browser, response and assertion signed', lambda: saml(False))
    scenario('SAML login in a browser, assertion encrypted', lambda: saml(True))

    def tls():
        c = ssl.create_default_context()
        c.check_hostname, c.verify_mode = False, ssl.CERT_NONE  # the run's own self-signed certificate, on localhost
        with urllib.request.urlopen(f'https://127.0.0.1:{HTTPS}/realms/demo', context=c, timeout=60) as r:
            r.read()
    scenario('a request over TLS', tls)


env = {k: v for k, v in os.environ.items() if not k.startswith(('KC_', 'KEYCLOAK_', 'JAVA_OPTS'))}
env['JAVA_HOME'] = jdk
kc = os.path.join(home, 'bin', 'kc.sh')
store = os.path.join(out, 'tls.p12')
if not os.path.exists(store):
    subprocess.run([os.path.join(jdk, 'bin', 'keytool'), '-genkeypair', '-alias', 'tls', '-keyalg', 'EC', '-dname',
                    'CN=localhost', '-keystore', store, '-storetype', 'PKCS12', '-storepass', 'recording'], check=True)
with open(os.path.join(out, 'record.jfc'), 'w') as f:
    f.write(JFC)
recording = os.path.join(out, 'recording.jfr')
log = open(os.path.join(out, 'keycloak.log'), 'w')
# built beforehand, so that what the build asks for isn't recorded
subprocess.run([kc, 'build', '--db=dev-file', '--cache=local'], env=env, stdout=log, stderr=log, check=True)
env |= {'KC_BOOTSTRAP_ADMIN_USERNAME': 'admin', 'KC_BOOTSTRAP_ADMIN_PASSWORD': password,
        'JAVA_OPTS_APPEND': f'-XX:FlightRecorderOptions:stackdepth=512 -XX:StartFlightRecording:filename={recording},'
                            f'settings={out}/record.jfc,dumponexit=true'}
server = subprocess.Popen([kc, 'start', '--optimized', '--http-enabled=true', '--http-host=127.0.0.1', f'--http-port={HTTP}',
                           f'--https-port={HTTPS}', '--hostname-strict=false', f'--https-key-store-file={store}',
                           '--https-key-store-password=recording'], env=env, stdout=log, stderr=log, start_new_session=True)
try:
    for _ in range(120):
        if server.poll() is not None:
            sys.exit(f'Keycloak ended with {server.returncode}, see {log.name}')
        try:
            call('GET', '/realms/master')
            break
        except Exception:
            time.sleep(1)
    else:
        sys.exit(f'Keycloak not up after 2 minutes, see {log.name}')
    done.append('ok      start-up')
    scenarios()
finally:
    if server.poll() is None:
        os.killpg(server.pid, signal.SIGTERM)
        server.wait(60)
    with open(os.path.join(out, 'scenarios.txt'), 'w') as f:
        f.write('\n'.join(done) + '\n')
print('\n'.join(done))
