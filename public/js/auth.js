const $ = id => document.getElementById(id);
const show = (text, ok) => { $('msg').textContent = text; $('msg').className = 'msg' + (ok ? ' ok' : ''); };
const post = (url, body) => fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
  .then(async r => ({ ok: r.ok, data: await r.json() }));

const EYE_OPEN = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>';
const EYE_OFF = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>';

if ($('togglePwd') && $('password')) {
  $('togglePwd').innerHTML = EYE_OPEN;
  $('togglePwd').addEventListener('click', () => {
    const hidden = $('password').type === 'password';
    $('password').type = hidden ? 'text' : 'password';
    $('togglePwd').innerHTML = hidden ? EYE_OFF : EYE_OPEN;
    $('togglePwd').setAttribute('aria-label', hidden ? 'Hide password' : 'Show password');
    $('togglePwd').setAttribute('aria-pressed', String(hidden));
  });
}

if ($('loginForm')) $('loginForm').addEventListener('submit', async e => {
  e.preventDefault(); show('');
  const identifier = $('identifier').value.trim();
  const password = $('password').value;
  const { ok, data } = await post('/api/login', { identifier, password });
  if (!ok) return show(data.error || 'Login failed.');

  try {
    if (data.keys) {
      await unlockPrivateKey(data.keys, password);
    }
    location.href = '/home.html';
  } catch (err) {
    show(err.message || 'Could not unlock your encryption keys.');
  }
});

if ($('registerForm')) $('registerForm').addEventListener('submit', async e => {
  e.preventDefault();
  const username = $('username').value.trim(), email = $('email').value.trim(), password = $('password').value;
  const fullName = $('fullName') ? $('fullName').value.trim() : '';
  const designation = $('designation') ? $('designation').value.trim() : '';
  if (password.length < 8) return show('Password must be at least 8 characters.');
  show('Creating your account and encryption keys…', true);
  try {
    const keys = await makeKeys(password);
    const { ok, data } = await post('/api/register', { username, email, password, fullName, designation, ...keys });
    if (ok) { show('Account created. Redirecting to log in…', true); setTimeout(() => location.href = '/', 1200); }
    else show(data.error);
  } catch { show('Your browser could not generate keys. Use localhost or HTTPS.'); }
});
