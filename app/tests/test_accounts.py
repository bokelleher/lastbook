#!/usr/bin/env python3
"""Accounts for a library shared on a network (accounts.py and its part of server.py): who gets in, who may manage accounts,
what the files hold, and how guessing is slowed.

  PYTHONDONTWRITEBYTECODE=1 <venv python> -B app/tests/test_accounts.py [-v]

Uses the made-up library in derived/app-build/testdata (no model). Never packaged."""
import http.client, json, os, stat, sys, tempfile, threading, unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'app'), str(HERE)]
import fixture  # noqa: E402
DATA = fixture.ensure()
os.environ['LASTBOOK_DATA'] = str(DATA)
os.environ['SURVIVAL_MODEL_BASE'] = 'http://127.0.0.1:9'
os.environ['SURVIVAL_DISABLE_INDEX_WATCH'] = '1'
sys.modules['onnxruntime'] = None
import accounts  # noqa: E402
import server  # noqa: E402

accounts.SCRYPT = {'n': 2 ** 4, 'r': 8, 'p': 1}   # the real cost is 0.1 s a try: too slow for a few hundred of them here
ELSEWHERE = '192.168.77.7'


class Store(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.a = accounts.Accounts(Path(self.dir.name) / 'derived')

    def tearDown(self):
        self.dir.cleanup()

    def test_off_until_the_first_account_which_is_an_administrator(self):
        self.assertFalse(self.a.enabled())
        with self.assertRaises(accounts.Refused):
            self.a.add('ann', 'correct horse')              # a reader cannot be first: nobody could manage accounts
        self.a.add('Ann', 'correct horse', admin=True)
        self.assertTrue(self.a.enabled())
        self.assertEqual(self.a.listing()[0]['name'], 'ann')   # one person whatever the capitals
        with self.assertRaises(accounts.Refused):
            self.a.add('ANN', 'another password')

    def test_names_and_passwords_that_are_refused(self):
        for name in ('', ' ', '../x', 'a b', 'x' * 33, '-dash', 'é'):
            with self.assertRaises(accounts.Refused, msg=name):
                self.a.add(name, 'correct horse', admin=True)
        for pw in ('', 'short', 'x' * 257, None, 12345678):
            with self.assertRaises(accounts.Refused, msg=repr(pw)):
                self.a.add('ann', pw, admin=True)

    def test_files_are_private_and_hold_no_password_or_cookie(self):
        self.a.add('ann', 'correct horse', admin=True)
        token, who = self.a.sign_in('ann', 'correct horse', ELSEWHERE)
        self.assertEqual(who, {'name': 'ann', 'admin': True})
        for f in (self.a.users_file, self.a.sessions_file):
            text = f.read_text(encoding='utf-8')
            self.assertNotIn('correct horse', text)
            self.assertNotIn(token, text)
            if os.name != 'nt':
                self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)

    def test_a_sign_in_outlives_a_restart_and_ends_with_the_account(self):
        self.a.add('ann', 'correct horse', admin=True)
        self.a.add('bob', 'battery staple')
        token, _ = self.a.sign_in('bob', 'battery staple', ELSEWHERE)
        again = accounts.Accounts(self.a.folder)             # the server started again
        self.assertEqual(again.session(token), {'name': 'bob', 'admin': False})
        again.remove('bob')                                  # as the command does, beside a running server
        self.assertIsNone(self.a.session(token))             # which sees it without being told
        self.assertIsNone(self.a.session('not-a-cookie'))
        self.assertIsNone(self.a.session(None))

    def test_a_new_password_signs_the_other_devices_out(self):
        self.a.add('ann', 'correct horse', admin=True)
        here, _ = self.a.sign_in('ann', 'correct horse', ELSEWHERE)
        there, _ = self.a.sign_in('ann', 'correct horse', '192.168.77.8')
        self.a.set_password('ann', 'a new password', keep=here)
        self.assertIsNotNone(self.a.session(here))
        self.assertIsNone(self.a.session(there))
        with self.assertRaises(accounts.Refused):
            self.a.sign_in('ann', 'correct horse', ELSEWHERE)
        self.a.sign_in('ann', 'a new password', ELSEWHERE)

    def test_there_is_always_an_administrator(self):
        self.a.add('ann', 'correct horse', admin=True)
        self.a.add('bob', 'battery staple')
        with self.assertRaises(accounts.Refused):
            self.a.set_admin('ann', False)
        with self.assertRaises(accounts.Refused):
            self.a.remove('ann')
        self.a.set_admin('bob', True)
        self.a.set_admin('ann', False)
        self.a.remove('ann')
        self.a.remove('bob')                                 # the last account may go: accounts are off again
        self.assertFalse(self.a.enabled())

    def test_guessing_is_locked_out_per_name_and_address(self):
        self.a.add('ann', 'correct horse', admin=True)
        for _ in range(accounts.LOCK_AFTER):
            with self.assertRaisesRegex(accounts.Refused, 'do not match'):
                self.a.sign_in('ann', 'wrong', ELSEWHERE)
        with self.assertRaisesRegex(accounts.Refused, 'Too many'):
            self.a.sign_in('ann', 'correct horse', ELSEWHERE)    # even the right one, until the wait is over
        self.a.sign_in('ann', 'correct horse', '192.168.77.8')   # the person at another device is not locked out by it
        with self.assertRaisesRegex(accounts.Refused, 'do not match'):
            self.a.sign_in('nobody', 'wrong', ELSEWHERE)         # a name that does not exist reads the same as a wrong password

    def test_one_address_trying_many_names_waits_too(self):
        self.a.add('ann', 'correct horse', admin=True)
        for i in range(accounts.ADDRESS_TRIES):
            with self.assertRaisesRegex(accounts.Refused, 'do not match'):
                self.a.sign_in(f'name{i}', 'wrong', ELSEWHERE)
        with self.assertRaisesRegex(accounts.Refused, 'Too many'):
            self.a.sign_in('ann', 'correct horse', ELSEWHERE)


class Elsewhere(server.Handler):
    """Requests as another device on the network sends them: the test's own are all from this computer."""
    def setup(self):
        super().setup()
        self.client_address = (ELSEWHERE, self.client_address[1])

    def log_message(self, *a):
        pass


class Http(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.was = server.LAN_KEY, server.ACCOUNTS
        server.LAN_KEY = 'the-access-key'
        cls.far = server.library.http.server.ThreadingHTTPServer(('127.0.0.1', 0), Elsewhere)
        cls.near = server.library.http.server.ThreadingHTTPServer(('127.0.0.1', 0), type('Near', (server.Handler,), {'log_message': lambda *a: None}))
        for s in (cls.far, cls.near):
            threading.Thread(target=s.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        for s in (cls.far, cls.near):
            s.shutdown()
            s.server_close()
        server.LAN_KEY, server.ACCOUNTS = cls.was
        cls.dir.cleanup()

    def setUp(self):
        self.n = getattr(Http, 'n', 0) + 1
        Http.n = self.n
        server.ACCOUNTS = self.store = accounts.Accounts(Path(self.dir.name) / str(self.n))

    def ask(self, method, path, body=None, cookie=None, near=False, origin=None):
        srv = self.near if near else self.far
        c = http.client.HTTPConnection('127.0.0.1', srv.server_address[1], timeout=20)
        h = {}
        if cookie:
            h['Cookie'] = cookie
        if origin:
            h['Origin'] = origin
        data = None
        if body is not None:
            data, h['Content-Type'] = json.dumps(body).encode(), 'application/json'
        c.request(method, path, data, h)
        r = c.getresponse()
        raw = r.read()
        c.close()
        try:
            d = json.loads(raw)
        except ValueError:
            d = raw
        return r, d

    def sign_in(self, name, password):
        r, d = self.ask('POST', '/api/login', {'name': name, 'password': password})
        self.assertEqual(r.status, 200, d)
        cookie = r.getheader('Set-Cookie')
        self.assertIn('HttpOnly', cookie)
        self.assertIn('SameSite=Strict', cookie)
        return cookie.split(';')[0]

    def test_without_accounts_the_access_link_works_as_before(self):
        self.assertEqual(self.ask('GET', '/')[0].status, 403)
        r, _ = self.ask('GET', '/?key=the-access-key')
        self.assertEqual(r.status, 302)
        key = r.getheader('Set-Cookie').split(';')[0]
        r, d = self.ask('GET', '/api/account', cookie=key)
        self.assertEqual((r.status, d['accounts'], d['name'], d['admin'], d['this_computer']), (200, False, None, False, False))
        # a device that came in by the link cannot make itself the first administrator
        self.assertEqual(self.ask('POST', '/api/accounts', {'action': 'add', 'name': 'eve', 'password': 'let me in now'}, cookie=key)[0].status, 403)
        self.assertEqual(self.ask('GET', '/api/accounts', cookie=key)[0].status, 403)
        self.assertFalse(self.store.enabled())
        self.assertEqual(self.ask('GET', '/login', cookie=key)[0].status, 302)     # nothing to sign in to

    def first(self):
        r, d = self.ask('POST', '/api/accounts', {'action': 'add', 'name': 'Ann', 'password': 'correct horse'}, near=True)
        self.assertEqual(r.status, 200, d)
        self.assertEqual(d['users'][0]['name'], 'ann')
        self.assertTrue(d['users'][0]['admin'])      # though it did not ask to be

    def test_with_accounts_another_device_signs_in(self):
        self.first()
        r, _ = self.ask('GET', '/')
        self.assertEqual((r.status, r.getheader('Location')), (302, '/login'))
        r, d = self.ask('GET', '/api/topics')
        self.assertEqual((r.status, r.getheader('X-Lastbook-Sign-In')), (401, '1'))
        self.assertEqual(self.ask('GET', '/ui/app.js')[0].status, 302)
        self.assertEqual(self.ask('POST', '/api/chat', {'messages': []})[0].status, 401)
        r, _ = self.ask('GET', '/?key=the-access-key')                          # the link is off
        self.assertEqual((r.status, r.getheader('Location'), r.getheader('Set-Cookie')), (302, '/login', None))
        self.assertEqual(self.ask('GET', '/', cookie='sg_key=the-access-key')[0].status, 302)
        r, page = self.ask('GET', '/login')
        self.assertEqual(r.status, 200)
        self.assertIn(b'Sign in', page)
        self.assertEqual(self.ask('HEAD', '/login')[0].status, 200)
        r, d = self.ask('POST', '/api/login', {'name': 'ann', 'password': 'wrong'})
        self.assertEqual((r.status, r.getheader('Set-Cookie')), (403, None))
        self.assertEqual(self.ask('POST', '/api/login', {'name': 'ann', 'password': 'correct horse'}, origin='http://evil.example')[0].status, 403)
        self.assertEqual(self.ask('POST', '/api/login', ['not', 'an', 'object'])[0].status, 403)
        cookie = self.sign_in('ANN', 'correct horse')
        self.assertEqual(self.ask('GET', '/', cookie=cookie)[0].status, 200)
        r, d = self.ask('GET', '/api/account', cookie=cookie)
        self.assertEqual((d['accounts'], d['name'], d['admin'], d['this_computer'], d['lan']), (True, 'ann', True, False, True))
        self.assertEqual(self.ask('GET', '/login', cookie=cookie)[0].status, 302)
        r, _ = self.ask('POST', '/api/logout', cookie=cookie)
        self.assertIn('Max-Age=0', r.getheader('Set-Cookie'))
        self.assertEqual(self.ask('GET', '/api/account', cookie=cookie)[0].status, 401)
        self.assertEqual(self.ask('GET', '/', near=True)[0].status, 200)         # this computer never signs in

    def test_only_an_administrator_manages_accounts(self):
        self.first()
        ann = self.sign_in('ann', 'correct horse')
        r, d = self.ask('POST', '/api/accounts', {'action': 'add', 'name': 'bob', 'password': 'battery staple'}, cookie=ann)
        self.assertEqual(r.status, 200, d)
        self.assertEqual([(u['name'], u['admin']) for u in d['users']], [('ann', True), ('bob', False)])
        bob = self.sign_in('bob', 'battery staple')
        self.assertEqual(self.ask('GET', '/api/account', cookie=bob)[1]['admin'], False)
        self.assertEqual(self.ask('GET', '/api/accounts', cookie=bob)[0].status, 403)
        for body in ({'action': 'add', 'name': 'eve', 'password': 'let me in now'}, {'action': 'admin', 'name': 'bob', 'admin': True},
                     {'action': 'password', 'name': 'ann', 'password': 'mine now, thanks'}, {'action': 'remove', 'name': 'ann'}):
            self.assertEqual(self.ask('POST', '/api/accounts', body, cookie=bob)[0].status, 403, body)
        self.assertEqual(self.ask('POST', '/api/accounts', body, cookie=ann, origin='http://evil.example')[0].status, 403)   # another site's page, with the cookie
        self.assertEqual([u['name'] for u in self.ask('GET', '/api/accounts', cookie=ann)[1]['users']], ['ann', 'bob'])
        # the only administrator stays one
        self.assertEqual(self.ask('POST', '/api/accounts', {'action': 'admin', 'name': 'ann', 'admin': False}, cookie=ann)[0].status, 400)
        self.assertEqual(self.ask('POST', '/api/accounts', {'action': 'remove', 'name': 'ann'}, cookie=ann)[0].status, 400)
        self.assertEqual(self.ask('POST', '/api/accounts', {'action': 'nonsense', 'name': 'bob'}, cookie=ann)[0].status, 400)
        # bob changes his own password: the current one is asked for
        self.assertEqual(self.ask('POST', '/api/account/password', {'current': 'wrong', 'new': 'a better password'}, cookie=bob)[0].status, 400)
        self.assertEqual(self.ask('POST', '/api/account/password', {'current': 'battery staple', 'new': 'short'}, cookie=bob)[0].status, 400)
        self.assertEqual(self.ask('POST', '/api/account/password', {'current': 'battery staple', 'new': 'a better password'}, cookie=bob)[0].status, 200)
        self.assertEqual(self.ask('GET', '/api/account', cookie=bob)[0].status, 200)    # still signed in here
        self.assertEqual(self.ask('POST', '/api/login', {'name': 'bob', 'password': 'battery staple'})[0].status, 403)
        # removed: signed out at once
        self.assertEqual(self.ask('POST', '/api/accounts', {'action': 'remove', 'name': 'bob'}, cookie=ann)[0].status, 200)
        self.assertEqual(self.ask('GET', '/api/account', cookie=bob)[0].status, 401)

    def test_wrong_passwords_lock_the_sign_in(self):
        self.first()
        for _ in range(accounts.LOCK_AFTER):
            self.assertEqual(self.ask('POST', '/api/login', {'name': 'ann', 'password': 'wrong'})[0].status, 403)
        r, d = self.ask('POST', '/api/login', {'name': 'ann', 'password': 'correct horse'})
        self.assertEqual(r.status, 403)
        self.assertIn('Too many', d['error'])


if __name__ == '__main__':
    unittest.main()
