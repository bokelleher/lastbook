'use strict';
/* Accounts, when the library is shared on a network with names and passwords (accounts.py, server.py --add-user).
   Without them this file adds nothing to the page. With them: who is signed in and Sign out at the foot of the sidebar,
   and for an administrator the Users page (#/users). Loaded before app.js; page() runs later and uses its helpers. */
const Accounts = (() => {
  let me = null;
  const plain = window.fetch.bind(window);
  // A sign-in that ended (signed out elsewhere, removed, expired): the app's next request says so, and the page goes to sign in.
  window.fetch = (...a) => plain(...a).then(r => { if (r.status === 401 && r.headers.get('X-Lastbook-Sign-In')) location.href = '/login'; return r });
  const post = async (u, body) => {
    const r = await plain(u, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || 'Server error ' + r.status);
    return d;
  };
  const ICON = '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.6-3.6 3.2-5.5 6.5-5.5s5.900 1.900 6.5 5.500M16 4.800a3.500 3.500 0 0 1 0 6.400M18.500 14.900c1.700.8 2.700 2.500 3 5.100"/></svg>';
  const CSS = `
.acct-me{display:flex;align-items:center;gap:8px;padding:8px 10px 2px;font-size:14px;color:var(--ink2)}
.acct-me a{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;text-decoration:none}
.acct-me b{font-weight:600;color:var(--ink)}
.acct-me button{margin-left:auto;flex:none;border:0;background:none;color:var(--accent);font:inherit;padding:4px 0;cursor:pointer}
.plat-win.compact:not(.side-open) .acct-me{display:none}
.acct table{width:100%;border-collapse:collapse;margin:8px 0 4px}
.acct th{text-align:left;font-size:14px;font-weight:600;color:var(--ink3);padding:8px 10px 8px 0;border-bottom:1px solid var(--line)}
.acct td{padding:10px 10px 10px 0;border-bottom:1px solid var(--line2);vertical-align:middle}
.acct td.acts{text-align:right;padding-right:0;white-space:nowrap}
.acct .lnk{border:0;background:none;color:var(--accent);font:inherit;padding:6px 0 6px 14px;cursor:pointer}
.acct .lnk.warn{color:var(--warn,#b3261e)}
.acct .tag{display:inline-block;font-size:13.5px;padding:2px 9px;border-radius:999px;background:var(--accent-soft);color:var(--ink)}
.acct form{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin:10px 0 0}
.acct input[type=text],.acct input[type=password]{min-height:40px;padding:8px 12px;border:1px solid var(--line);border-radius:10px;background:var(--paper);color:var(--ink);font:inherit;min-width:0;flex:1 1 170px;max-width:260px}
.acct label.chk{display:inline-flex;align-items:center;gap:7px;font-size:15.5px}
.acct h2{font-size:20px;margin:30px 0 4px}
.acct .msg{min-height:1.4em;margin:10px 0 0;font-size:15.5px}
.acct .msg.bad{color:var(--warn,#b3261e)}
.acct .scroll{overflow-x:auto}
.acct .who{display:flex;flex-wrap:wrap;align-items:center;gap:6px 10px;margin:2px 0 14px;color:var(--ink2)}
.acct .who b{color:var(--ink)}
.acct .who .btn{margin-left:6px}
@media (max-width:640px){.acct th.opt,.acct td.opt{display:none}.acct input[type=text],.acct input[type=password]{flex-basis:100%;max-width:none}.acct td.acts{white-space:normal}}`;

  async function init() {
    try { const r = await plain('/api/account'); me = r.ok ? await r.json() : null } catch { me = null }
    if (!me) return;
    document.head.appendChild(Object.assign(document.createElement('style'), { textContent: CSS }));
    if (me.admin && me.lan) {
      const nav = document.querySelector('.side>.side-nav:not(.side-end)');
      if (nav) nav.insertAdjacentHTML('beforeend', `<a class="row-s" href="#/users" data-nav="users" tabindex="-1">${ICON}<span>Users</span></a>`);
    }
    if (me.name) {
      const end = document.querySelector('.side-end');
      if (end) {
        const p = document.createElement('p');
        p.className = 'acct-me';
        p.innerHTML = '<span>Signed in as</span> <a href="#/users" title="Your account"><b></b></a><button type="button">Sign out</button>';
        p.querySelector('b').textContent = p.querySelector('b').title = me.name;
        p.querySelector('button').onclick = signOut;
        end.prepend(p);
      }
    }
    if (me.name || (me.admin && me.lan)) {   // a phone has no sidebar: its way to the account page, and to Sign out there
      const tabs = document.querySelector('.tabbar');
      if (tabs) tabs.insertAdjacentHTML('beforeend', `<a href="#/users" data-nav="users">${ICON}${me.admin ? 'Users' : 'Account'}</a>`);
    }
    if ((location.hash || '').startsWith('#/users') && window.route) window.route();   // opened straight on Users: the row to select is there now
  }

  async function signOut() {
    try { await post('/api/logout') } catch { }
    location.href = '/login';
  }

  const when = t => t ? new Date(t * 1000).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : 'Never';

  async function page(main) {
    setTitle('Users');
    if (!me) { try { const r = await plain('/api/account'); me = r.ok ? await r.json() : null } catch { } }
    if (!me || !me.admin || !me.lan) {
      setTitle(me && me.name ? 'Your account' : 'Users');
      main.innerHTML = `<div class="acct"><h1>${me && me.name ? 'Your account' : 'Users'}</h1>${me && me.name ? who() + ownForm() : `<p class="lead">${me && !me.lan ? 'Accounts are for a library shared on a network. This one is open on this computer only.' : 'Only an administrator can manage accounts.'}</p>`}</div>`;
      wireOwn(main);
      return;
    }
    let users = [];
    const draw = note => {
      const admins = users.filter(u => u.admin).length;
      main.innerHTML = `<div class="acct"><h1>Users</h1>${me.name ? who() : ''}
<p class="lead">${users.length ? 'People sign in with a name and a password to use this library from another device. This computer never has to.' : 'There are no accounts, so other devices get in with the access link. Add the first account to switch to names and passwords: the access link then stops working.'}</p>
${users.length ? `<div class="scroll"><table><thead><tr><th>Name</th><th>Role</th><th class="opt">Last signed in</th><th class="opt">Devices</th><th></th></tr></thead><tbody>${users.map(u => `<tr data-name="${esc(u.name)}">
<td><b>${esc(u.name)}</b>${u.name === me.name ? ' <span class="muted">(you)</span>' : ''}</td>
<td>${u.admin ? '<span class="tag">Administrator</span>' : 'Reader'}</td>
<td class="opt">${esc(when(u.last_sign_in))}</td><td class="opt">${u.signed_in}</td>
<td class="acts"><button class="lnk" data-act="password">Set password</button>${u.admin ? (admins > 1 ? '<button class="lnk" data-act="reader">Make reader</button>' : '') : '<button class="lnk" data-act="admin">Make administrator</button>'}${u.admin && admins === 1 && users.length > 1 ? '' : '<button class="lnk warn" data-act="remove">Remove</button>'}</td></tr>`).join('')}</tbody></table></div>` : ''}
<p class="msg${note && note.bad ? ' bad' : ''}" id="acctMsg" role="status">${note ? esc(note.text) : ''}</p>
<h2>Add ${users.length ? 'an' : 'the first'} account</h2>
<form id="acctAdd" autocomplete="off">
<label class="sr" for="acctName">Name</label><input type="text" id="acctName" placeholder="Name" maxlength="32" autocapitalize="none" autocorrect="off" spellcheck="false" required>
<label class="sr" for="acctPw">Password</label><input type="password" id="acctPw" placeholder="Password (8 or more)" minlength="8" maxlength="256" autocomplete="new-password" required>
${users.length ? '<label class="chk"><input type="checkbox" id="acctAdmin"> Administrator</label>' : '<span class="muted small">The first account is an administrator.</span>'}
<button class="btn">Add</button></form>
${me.name ? ownForm() : ''}</div>`;
      wire();
    };
    const run = async (body, done) => {
      try { users = (await post('/api/accounts', body)).users; draw({ text: done }) }
      catch (e) { draw({ text: e.message, bad: true }) }
    };
    const wire = () => {
      $('#acctAdd').addEventListener('submit', e => {
        e.preventDefault();
        const name = $('#acctName').value.trim();
        run({ action: 'add', name, password: $('#acctPw').value, admin: !!($('#acctAdmin') && $('#acctAdmin').checked) }, `Added ${name.toLowerCase()}.`);
      });
      $$('.acct [data-act]').forEach(b => b.onclick = () => {
        const tr = b.closest('tr'), name = tr.dataset.name, act = b.dataset.act;
        if (act === 'admin') run({ action: 'admin', name, admin: true }, `${name} is now an administrator.`);
        else if (act === 'reader') run({ action: 'admin', name, admin: false }, `${name} is now a reader.`);
        else if (act === 'remove') {
          const last = users.length === 1;
          if (confirm(last ? `Remove ${name}? This is the last account: accounts turn off and the access link works again.` : `Remove ${name}? They are signed out on every device.`)) run({ action: 'remove', name }, `Removed ${name}.`);
        } else if (act === 'password') {
          const cell = tr.querySelector('.acts');
          cell.innerHTML = `<form autocomplete="off" style="justify-content:flex-end;margin:0"><label class="sr" for="acctNew">New password for ${esc(name)}</label><input type="password" id="acctNew" placeholder="New password" minlength="8" maxlength="256" autocomplete="new-password" required><button class="btn">Save</button><button type="button" class="btn plain">Cancel</button></form>`;
          cell.querySelector('input').focus();
          cell.querySelector('button[type=button]').onclick = () => draw();
          cell.querySelector('form').addEventListener('submit', e => { e.preventDefault(); run({ action: 'password', name, password: cell.querySelector('input').value }, `New password set for ${name}. They are signed out on their other devices.`) });
        }
      });
      wireOwn(main);
    };
    try { users = (await plain('/api/accounts').then(r => r.json())).users || [] } catch { }
    draw();
  }

  const who = () => `<p class="who"><span>Signed in as <b>${esc(me.name)}</b>${me.admin ? ', an administrator' : ''}.</span> <button type="button" class="btn plain" id="acctOut">Sign out</button></p>`;
  const ownForm = () => `<h2>Your password</h2>
<form id="acctOwn" autocomplete="off">
<label class="sr" for="acctCur">Current password</label><input type="password" id="acctCur" placeholder="Current password" maxlength="256" autocomplete="current-password" required>
<label class="sr" for="acctMine">New password</label><input type="password" id="acctMine" placeholder="New password" minlength="8" maxlength="256" autocomplete="new-password" required>
<button class="btn">Change</button></form><p class="msg" id="acctOwnMsg" role="status"></p>`;

  function wireOwn(main) {
    const out = main.querySelector('#acctOut');
    if (out) out.onclick = signOut;
    const f = main.querySelector('#acctOwn');
    if (!f) return;
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const m = main.querySelector('#acctOwnMsg');
      try {
        await post('/api/account/password', { current: f.querySelector('#acctCur').value, new: f.querySelector('#acctMine').value });
        f.reset(); m.className = 'msg'; m.textContent = 'Your password is changed. Your other devices are signed out.';
      } catch (err) { m.className = 'msg bad'; m.textContent = err.message }
    });
  }

  init();
  return { page, me: () => me };
})();
