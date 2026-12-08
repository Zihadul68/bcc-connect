const $ = id => document.getElementById(id);
const show = (text, ok) => { $('msg').textContent = text; $('msg').className = 'msg' + (ok ? ' ok' : ''); };
const post = (url, body) => fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
  .then(async r => ({ ok: r.ok, data: await r.json() }));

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
  if (password.length < 8) return show('Password must be at least 8 characters.');
  show('Creating your account and encryption keys…', true);
  try {
    const keys = await makeKeys(password);
    const { ok, data } = await post('/api/register', { username, email, password, ...keys });
    if (ok) { show('Account created. Redirecting to log in…', true); setTimeout(() => location.href = '/', 1200); }
    else show(data.error);
  } catch { show('Your browser could not generate keys. Use localhost or HTTPS.'); }
});
