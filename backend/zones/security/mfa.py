"""Second factor for the GUI login: authenticator-app code (TOTP) or passkey (WebAuthn).

Password OK -> login_result() answers with a short-lived signed ticket instead of the API token. The token is issued
only after a factor is proven (or, when none is set up yet and MFA is required, after the first one is enrolled).
"""
import base64
import hashlib
import hmac
import json
import secrets
import struct
import time

from django.conf import settings
from django.core import signing
from django.core.cache import cache
from rest_framework.authtoken.models import Token

from ..models import Passkey, TotpDevice

TICKET_AGE = 600  # seconds
MAX_FAILS = 5  # wrong codes per user per FAIL_WINDOW


# Text shown to the user for each failure. MfaError carries only the key, so no exception text can reach a response.
MESSAGES = {
    'expired': 'Sign-in session expired: sign in again.',
    'locked': 'Too many wrong attempts: try again in a few minutes.',
    'wrong_code': 'Wrong code.',
    'request_expired': 'Request expired: try again.',
    'setup_expired': 'Request expired: start the setup again.',
    'bad_passkey': 'Invalid passkey or domain not allowed (check WEBAUTHN_RP_ID and WEBAUTHN_ORIGINS).',
    'no_passkey': 'No passkey registered.',
    'forbidden': 'Not authorised.',
    'grant': 'Confirmation missing or expired: confirm with your second factor again.',
}


class MfaError(Exception):
    def __init__(self, key):
        super().__init__(key)
        self.key = key

    @property
    def text(self):
        return MESSAGES[self.key]


# ---- tickets and brute-force guard
def make_ticket(user, kind):
    return signing.dumps({'u': user.pk, 'k': kind, 'j': secrets.token_urlsafe(12)}, salt='mfa-ticket')


def read_ticket(ticket, kind, consume=False):
    from django.contrib.auth import get_user_model
    try:
        d = signing.loads(ticket if isinstance(ticket, str) else '', salt='mfa-ticket', max_age=TICKET_AGE)
        if d.get('k') != kind:
            raise signing.BadSignature
        user = get_user_model().objects.get(pk=d['u'], is_staff=True, is_active=True)
    except (signing.BadSignature, get_user_model().DoesNotExist):
        raise MfaError('expired') from None
    jti = d.get('j')
    if jti and cache.get(f'mfa-ticket-used:{jti}'):
        raise MfaError('expired')
    if kind == 'setup' and methods(user):
        raise MfaError('expired')
    if consume and jti and not cache.add(f'mfa-ticket-used:{jti}', 1, TICKET_AGE + 60):
        raise MfaError('expired')
    return user


def _bump(key, limit):
    """Count an attempt before it is verified (atomic, so parallel guesses cannot all pass the check); locked when over the limit."""
    cache.add(key, 0, 300)
    try:
        n = cache.incr(key)
    except ValueError:
        return  # the counter expired between add() and incr(): the attempt just is not counted
    if n > limit:
        raise MfaError('locked')


def _undo(key):
    try:
        cache.decr(key)
    except ValueError:
        pass


def guard(user):
    """Counts this attempt as a failure; call ok(user) when the code was right."""
    _bump(f'mfa-fail:{user.pk}', MAX_FAILS)


def ok(user):
    _undo(f'mfa-fail:{user.pk}')


def fail(user):
    raise MfaError('wrong_code')


USER_MAX_FAILS = 100  # wrong passwords for one user per 5 minutes from all addresses together


def _login_keys(uname, ip):
    """(counter, limit) of a sign-in: per address, per user and address, per user. A user is locked for the addresses that guessed wrong,
    not everywhere: someone who only knows the user name cannot lock the owner out with a few wrong passwords (that needs USER_MAX_FAILS)."""
    u = uname[:64]
    return [(f'ip:{ip}', MAX_FAILS * 2), (f'uip:{u}|{ip}', MAX_FAILS * 2), (f'u:{u}', USER_MAX_FAILS)]


def login_guard(uname, ip):
    """Counts this sign-in as a failure; call login_ok when the password was right."""
    done = []
    for key, limit in _login_keys(uname, ip):
        try:
            _bump(f'login-fail:{key}', limit)
        except MfaError:
            for k in done:
                _undo(k)
            raise
        done.append(f'login-fail:{key}')


def login_ok(uname, ip):
    for key, _ in _login_keys(uname, ip)[1:]:  # never the per-address counter: one's own valid sign-in must not pay back guesses at other users (password spraying)
        _undo(f'login-fail:{key}')


def login_fail(uname, ip):
    pass  # already counted by login_guard


# ---- step-up: a logged-in user proves a factor again for one dangerous action (e.g. deleting a zone)
GRANT_AGE = 120  # seconds


def make_grant(user, scope):
    """Signed proof that this user has just passed a second factor for this one action (scope, e.g. "zone-delete:7")."""
    return signing.dumps({'u': user.pk, 's': scope, 'j': secrets.token_urlsafe(8)}, salt='mfa-grant')  # j: two grants of one second are not the same text


def use_grant(user, scope, grant):
    """Accepts a grant once: for this user and this scope, young enough, never used before."""
    try:
        d = signing.loads(grant, salt='mfa-grant', max_age=GRANT_AGE)
    except (signing.BadSignature, TypeError):  # TypeError: not a string (None, or a JSON number from the request body)
        raise MfaError('grant') from None
    if d.get('u') != user.pk or d.get('s') != scope or not cache.add('mfa-grant-used:' + hashlib.sha256(grant.encode()).hexdigest(), 1, GRANT_AGE + 60):
        raise MfaError('grant')


# ---- TOTP
def new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode()


def totp_code(secret, step):
    h = hmac.new(base64.b32decode(secret), struct.pack('>Q', step), hashlib.sha1).digest()
    o = h[-1] & 15
    return f'{(struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % 10**6:06d}'


def check_totp(device, code):
    """True if code is valid now (±1 step) and not used before."""
    now = int(time.time() // 30)
    code = (code or '').replace(' ', '')
    for step in (now - 1, now, now + 1):
        if step > device.last_step and hmac.compare_digest(totp_code(device.secret, step).encode(), code.encode()):  # bytes: compare_digest raises on a non-ASCII str
            if device.pk:
                if not TotpDevice.objects.filter(pk=device.pk, last_step__lt=step).update(last_step=step):
                    return False
            device.last_step = step
            return True
    return False


def totp_uri(user, secret):
    from urllib.parse import quote
    issuer = settings.MFA_ISSUER
    return f'otpauth://totp/{quote(issuer)}:{quote(user.get_username())}?secret={secret}&issuer={quote(issuer)}&digits=6&period=30'


# ---- state and login
def methods(user):
    out = []
    if TotpDevice.objects.filter(user=user, confirmed=True).exists():
        out.append('totp')
    if user.passkeys.exists():
        out.append('passkey')
    return out


def token_for(user):
    Token.objects.filter(user=user).delete()  # every sign-in starts a new session of SESSION_MAX_AGE; older ones of this user end
    return Token.objects.create(user=user).key


def login_result(user):
    """What a correct password gets: the token, or a ticket for the second step."""
    m = methods(user)
    if m:
        return {'mfa': 'verify', 'ticket': make_ticket(user, 'verify'), 'methods': m}
    if settings.MFA_REQUIRED:
        return {'mfa': 'setup', 'ticket': make_ticket(user, 'setup'), 'methods': []}
    return {'token': token_for(user)}


# ---- WebAuthn
def _b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode()


def _unb64(s):
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))


def registration_options(user):
    from webauthn import generate_registration_options, options_to_json
    from webauthn.helpers.structs import PublicKeyCredentialDescriptor
    opts = generate_registration_options(
        rp_id=settings.WEBAUTHN_RP_ID, rp_name=settings.MFA_ISSUER, user_id=str(user.pk).encode(), user_name=user.get_username(),
        exclude_credentials=[PublicKeyCredentialDescriptor(id=_unb64(p.credential_id)) for p in user.passkeys.all()])
    cache.set(f'webauthn-reg:{user.pk}', opts.challenge, 300)
    return json.loads(options_to_json(opts))


def register_passkey(user, credential, name):
    from webauthn import verify_registration_response
    challenge = cache.get(f'webauthn-reg:{user.pk}')
    if not challenge:
        raise MfaError('request_expired')
    cache.delete(f'webauthn-reg:{user.pk}')
    try:
        v = verify_registration_response(credential=credential, expected_challenge=challenge, expected_rp_id=settings.WEBAUTHN_RP_ID,
                                         expected_origin=settings.WEBAUTHN_ORIGINS)
    except Exception:
        raise MfaError('bad_passkey') from None
    if len(_b64(v.credential_id)) > 255:
        raise MfaError('bad_passkey')
    return Passkey.objects.create(user=user, credential_id=_b64(v.credential_id), public_key=_b64(v.credential_public_key),
                                  sign_count=v.sign_count, name=(name if isinstance(name, str) else '').strip()[:80] or 'Passkey')


def authentication_options(user):
    from webauthn import generate_authentication_options, options_to_json
    from webauthn.helpers.structs import PublicKeyCredentialDescriptor
    opts = generate_authentication_options(rp_id=settings.WEBAUTHN_RP_ID,
                                           allow_credentials=[PublicKeyCredentialDescriptor(id=_unb64(p.credential_id)) for p in user.passkeys.all()])
    cache.set(f'webauthn-auth:{user.pk}', opts.challenge, 300)
    return json.loads(options_to_json(opts))


def check_passkey(user, credential):
    from webauthn import verify_authentication_response
    challenge = cache.get(f'webauthn-auth:{user.pk}')
    pk = user.passkeys.filter(credential_id=(credential or {}).get('id', '')).first() if isinstance(credential, dict) else None
    if not challenge or not pk:
        return False
    cache.delete(f'webauthn-auth:{user.pk}')  # one challenge, one try
    try:
        v = verify_authentication_response(credential=credential, expected_challenge=challenge, expected_rp_id=settings.WEBAUTHN_RP_ID,
                                           expected_origin=settings.WEBAUTHN_ORIGINS, credential_public_key=_unb64(pk.public_key),
                                           credential_current_sign_count=pk.sign_count)
    except Exception:
        return False
    pk.sign_count = v.new_sign_count
    pk.save(update_fields=['sign_count'])
    return True
