"""Optional accounts for the server version shared on a network (server.py --lan): a name and a password in place of the access link.

Off until the first account exists. Then every device other than this computer signs in at /login, and the access link stops
working. Accounts are made on this computer (server.py --add-user NAME --admin) or by an administrator on the Users page.

Kept in the data folder, readable by the person running Lastbook only:
  derived/accounts.json   names, scrypt password hashes, who is an administrator
  derived/sessions.json   SHA-256 of each sign-in's cookie, so a restart signs nobody out and the file holds no usable cookie
Both are read again when they change on disk, so the commands work while the server runs. Standard library only.

Guessing is slowed per name and address, and per address: LOCK_AFTER wrong passwords in a row lock that pair for LOCK_FIRST
seconds, doubling to LOCK_MAX. Passwords cross the network as the page does: over plain HTTP on a LAN, anyone who can read the
traffic can read them. Put HTTPS in front before using this anywhere wider.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path

NAME_RE = re.compile(r'[a-z0-9][a-z0-9._-]{0,31}')
PASSWORD_MIN, PASSWORD_MAX = 8, 256
SCRYPT = {'n': 2 ** 15, 'r': 8, 'p': 1}       # about 0.1 s and 32 MB a try
SESSION_S = 30 * 24 * 3600                    # a sign-in lasts this long
COOKIE = 'lb_session'
LOCK_AFTER, LOCK_FIRST, LOCK_MAX = 5, 60, 15 * 60
ADDRESS_TRIES, ADDRESS_WINDOW = 30, 10 * 60   # wrong passwords from one address, any names, before it waits out the window


class Refused(Exception):
    """What was asked cannot be done; the message is for the person."""


def _hash(password, salt, n, r, p):
    return hashlib.scrypt(password.encode('utf-8'), salt=salt, n=n, r=r, p=p, dklen=32, maxmem=256 * 1024 * 1024)


def clean_name(name):
    """The name as stored: lower case, so Bo and bo are one person. Refused when it is not a name."""
    n = str(name or '').strip().lower()
    if not NAME_RE.fullmatch(n):
        raise Refused('A name is 1 to 32 letters, digits, dots, dashes or underscores, starting with a letter or digit.')
    return n


def check_password(password):
    if not isinstance(password, str) or not PASSWORD_MIN <= len(password) <= PASSWORD_MAX:
        raise Refused(f'A password is {PASSWORD_MIN} to {PASSWORD_MAX} characters.')
    return password


class Accounts:
    def __init__(self, folder):
        self.folder = Path(folder)
        self.users_file = self.folder / 'accounts.json'
        self.sessions_file = self.folder / 'sessions.json'
        self.lock = threading.RLock()
        self.users, self.sessions = {}, {}
        self._seen = {}             # file -> (mtime_ns, size) as last read or written
        self.fails = {}             # (name, address) -> [wrong in a row, locked until, locks so far]
        self.by_address = {}        # address -> [times of wrong passwords]
        self._dummy = (os.urandom(16), None)

    # -- files ----------------------------------------------------------------------------------------------------------
    def _stamp(self, f):
        try:
            st = f.stat()
            return st.st_mtime_ns, st.st_size
        except OSError:
            return None

    def _read(self, f, key):
        try:
            d = json.loads(f.read_text(encoding='utf-8')).get(key)
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError, AttributeError):
            return {}

    def _refresh(self):
        """Read a file again when it changed on disk: the commands and the server share these two files."""
        for f, key, attr in ((self.users_file, 'users', 'users'), (self.sessions_file, 'sessions', 'sessions')):
            now = self._stamp(f)
            if now != self._seen.get(f):
                setattr(self, attr, self._read(f, key) if now else {})
                self._seen[f] = now

    def _write(self, f, key, value):
        self.folder.mkdir(parents=True, exist_ok=True)
        tmp = f.with_name(f.name + '.tmp')
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as out:
            json.dump({key: value}, out, indent=1)
        os.replace(tmp, f)
        self._seen[f] = self._stamp(f)

    def _save_users(self):
        self._write(self.users_file, 'users', self.users)

    def _save_sessions(self):
        self._write(self.sessions_file, 'sessions', self.sessions)

    # -- who there is ---------------------------------------------------------------------------------------------------
    def enabled(self):
        with self.lock:
            self._refresh()
            return bool(self.users)

    def listing(self):
        with self.lock:
            self._refresh()
            now = time.time()
            live = {}
            for s in self.sessions.values():
                if s.get('until', 0) > now:
                    live[s.get('name')] = live.get(s.get('name'), 0) + 1
            return [{'name': n, 'admin': bool(u.get('admin')), 'created': u.get('created'), 'last_sign_in': u.get('last_sign_in'),
                     'signed_in': live.get(n, 0)} for n, u in sorted(self.users.items())]

    def get(self, name):
        with self.lock:
            self._refresh()
            u = self.users.get(name)
            return {'name': name, 'admin': bool(u.get('admin'))} if u else None

    def _admins(self):
        return [n for n, u in self.users.items() if u.get('admin')]

    def _set_password(self, name, password):
        salt = os.urandom(16)
        self.users[name].update(salt=salt.hex(), hash=_hash(password, salt, **SCRYPT).hex(), **SCRYPT)

    def add(self, name, password, admin=False):
        name, password = clean_name(name), check_password(password)
        with self.lock:
            self._refresh()
            if name in self.users:
                raise Refused(f'There is already an account named {name}.')
            if not self.users and not admin:
                raise Refused('The first account must be an administrator.')
            self.users[name] = {'admin': bool(admin), 'created': int(time.time()), 'last_sign_in': None}
            self._set_password(name, password)
            self._save_users()
        return name

    def remove(self, name):
        name = clean_name(name)
        with self.lock:
            self._refresh()
            if name not in self.users:
                raise Refused(f'There is no account named {name}.')
            if self.users[name].get('admin') and self._admins() == [name] and len(self.users) > 1:
                raise Refused('This is the only administrator. Make someone else an administrator first.')
            del self.users[name]
            self._save_users()
            self._end_sessions(name)
        return name

    def set_password(self, name, password, keep=None):
        """A new password signs that person out everywhere, except the sign-in whose cookie is keep."""
        name, password = clean_name(name), check_password(password)
        with self.lock:
            self._refresh()
            if name not in self.users:
                raise Refused(f'There is no account named {name}.')
            self._set_password(name, password)
            self._save_users()
            self._end_sessions(name, keep)
            self.fails = {k: v for k, v in self.fails.items() if k[0] != name}
        return name

    def set_admin(self, name, admin):
        name = clean_name(name)
        with self.lock:
            self._refresh()
            if name not in self.users:
                raise Refused(f'There is no account named {name}.')
            if not admin and self._admins() == [name]:
                raise Refused('This is the only administrator. Make someone else an administrator first.')
            self.users[name]['admin'] = bool(admin)
            self._save_users()
        return name

    # -- signing in -----------------------------------------------------------------------------------------------------
    def _verify(self, name, password):
        u = self.users.get(name)
        if not u:      # the same work for a name that does not exist, so the time taken tells nothing
            salt, _ = self._dummy
            _hash(password, salt, **SCRYPT)
            return False
        try:
            want = bytes.fromhex(u['hash'])
            got = _hash(password, bytes.fromhex(u['salt']), u['n'], u['r'], u['p'])
        except (KeyError, ValueError, TypeError):
            return False
        return hmac.compare_digest(want, got)

    def wait_for(self, name, address):
        """Seconds this name from this address must still wait, or 0."""
        now = time.time()
        with self.lock:
            f = self.fails.get((name, address))
            left = max(0, (f[1] - now) if f else 0)
            recent = [t for t in self.by_address.get(address, []) if now - t < ADDRESS_WINDOW]
            self.by_address[address] = recent
            if len(recent) >= ADDRESS_TRIES:
                left = max(left, ADDRESS_WINDOW - (now - recent[0]))
            return int(left + 0.999)

    def verify(self, name, password, address):
        """The stored name when the password is right; Refused with what to tell the person otherwise. Wrong tries are counted."""
        try:
            name = clean_name(name)
        except Refused:
            name = str(name or '').strip().lower()[:64]
        password = password if isinstance(password, str) else ''
        left = self.wait_for(name, address)
        if left:
            raise Refused(f'Too many wrong passwords. Try again in {left} seconds.' if left < 120 else f'Too many wrong passwords. Try again in {left // 60 + 1} minutes.')
        with self.lock:
            self._refresh()
        ok = len(password) <= PASSWORD_MAX and self._verify(name, password)     # outside the lock: one slow hash must not hold up every page
        now = time.time()
        with self.lock:
            if not ok:
                f = self.fails.setdefault((name, address), [0, 0, 0])
                f[0] += 1
                if f[0] >= LOCK_AFTER:
                    f[0], f[1], f[2] = 0, now + min(LOCK_MAX, LOCK_FIRST * 2 ** f[2]), f[2] + 1
                self.by_address.setdefault(address, []).append(now)
                if len(self.fails) > 20000:
                    self.fails = {k: v for k, v in self.fails.items() if v[1] > now}
                raise Refused('That name and password do not match.')
            self.fails.pop((name, address), None)
        return name

    def sign_in(self, name, password, address):
        """(cookie value, account) when the password is right; Refused otherwise."""
        name = self.verify(name, password, address)
        now = time.time()
        with self.lock:
            self._refresh()
            if name not in self.users:
                raise Refused('That name and password do not match.')
            token = secrets.token_urlsafe(32)
            self.sessions = {k: s for k, s in self.sessions.items() if s.get('until', 0) > now}
            self.sessions[hashlib.sha256(token.encode()).hexdigest()] = {'name': name, 'until': int(now + SESSION_S), 'since': int(now), 'address': address}
            self._save_sessions()
            self.users[name]['last_sign_in'] = int(now)
            self._save_users()
            return token, {'name': name, 'admin': bool(self.users[name].get('admin'))}

    def session(self, token):
        """The account a cookie belongs to, or None."""
        if not token or len(token) > 200:
            return None
        key = hashlib.sha256(token.encode()).hexdigest()
        with self.lock:
            self._refresh()
            s = self.sessions.get(key)
            if not s or s.get('until', 0) <= time.time():
                return None
            u = self.users.get(s.get('name'))
            return {'name': s['name'], 'admin': bool(u.get('admin'))} if u else None

    def sign_out(self, token):
        with self.lock:
            self._refresh()
            if self.sessions.pop(hashlib.sha256((token or '').encode()).hexdigest(), None):
                self._save_sessions()

    def _end_sessions(self, name, keep=None):
        kept = hashlib.sha256(keep.encode()).hexdigest() if keep else None
        left = {k: s for k, s in self.sessions.items() if s.get('name') != name or k == kept}
        if len(left) != len(self.sessions):
            self.sessions = left
            self._save_sessions()


def cookie_of(header):
    m = re.search(r'(?:^|;\s*)' + COOKIE + r'=([A-Za-z0-9_-]+)', header or '')
    return m.group(1) if m else None


def set_cookie(token):
    return f'{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_S}'


CLEAR_COOKIE = f'{COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0'


# ------------------------------------------------------------------------------------------------------------ commands --
def command(store, args):
    """server.py --add-user, --set-password, --remove-user, --list-users. Returns the exit code."""
    import getpass
    import sys

    def ask():
        if not sys.stdin.isatty():      # piped in, for scripts: one line
            return sys.stdin.readline().rstrip('\r\n')
        a = getpass.getpass('Password: ')
        if getpass.getpass('Again: ') != a:
            raise Refused('The two passwords are not the same.')
        return a
    try:
        if args.list_users:
            rows = store.listing()
            for r in rows:
                print(f"{r['name']}\t{'administrator' if r['admin'] else 'reader'}")
            if not rows:
                print('No accounts: the access link is in use.')
        elif args.add_user:
            clean_name(args.add_user)
            print('Added', store.add(args.add_user, ask(), admin=args.admin or not store.enabled()))
        elif args.set_password:
            clean_name(args.set_password)
            print('New password set for', store.set_password(args.set_password, ask()))
        elif args.remove_user:
            print('Removed', store.remove(args.remove_user))
    except Refused as e:
        print(e, file=sys.stderr)
        return 1
    return 0
