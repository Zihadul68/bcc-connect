const router = require('express').Router();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const pool = require('../db/pool');

const bad = (res, msg, code = 400) => res.status(code).json({ error: msg });

// Simple in-memory login rate limiter (10 failed attempts per IP per 15 minutes)
const loginAttempts = new Map();
const WINDOW_MS = 15 * 60 * 1000;
const MAX_ATTEMPTS = 10;

function checkRateLimit(ip) {
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry || now > entry.resetAt) return { blocked: false };
  if (entry.count >= MAX_ATTEMPTS) return { blocked: true, retryAfterSec: Math.ceil((entry.resetAt - now) / 1000) };
  return { blocked: false };
}

function recordFailedLogin(ip) {
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry || now > entry.resetAt) {
    loginAttempts.set(ip, { count: 1, resetAt: now + WINDOW_MS });
  } else {
    entry.count += 1;
  }
}

function clearLoginAttempts(ip) {
  loginAttempts.delete(ip);
}

// Periodically prune expired rate-limit entries
setInterval(() => {
  const now = Date.now();
  for (const [ip, entry] of loginAttempts.entries()) {
    if (now > entry.resetAt) loginAttempts.delete(ip);
  }
}, WINDOW_MS).unref();

router.post('/register', async (req, res) => {
  const { username, email, password, designation, fullName, publicKey, encryptedPrivateKey, keySalt, keyIv } = req.body;
  if (!/^[A-Za-z0-9_]{3,30}$/.test(username || '')) return bad(res, 'Username must be 3-30 letters, numbers or underscores.');
  if (!/^\S+@\S+\.\S+$/.test(email || '')) return bad(res, 'Enter a valid email address.');
  if (typeof password !== 'string' || password.length < 8) return bad(res, 'Password must be at least 8 characters.');
  if (!publicKey || !encryptedPrivateKey || !keySalt || !keyIv) return bad(res, 'Key generation failed. Please try again.');
  const cleanDesignation = typeof designation === 'string' && designation.trim() ? designation.trim().slice(0, 100) : null;
  const cleanFullName = typeof fullName === 'string' && fullName.trim() ? fullName.trim().slice(0, 100) : null;
  try {
    const hash = await bcrypt.hash(password, 12);
    await pool.query(
      'INSERT INTO users (username, email, password_hash, full_name, designation, public_key, encrypted_private_key, key_salt, key_iv) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)',
      [username, email.toLowerCase(), hash, cleanFullName, cleanDesignation, publicKey, encryptedPrivateKey, keySalt, keyIv]);
    res.status(201).json({ ok: true });
  } catch (e) {
    if (e.code === '23505') return bad(res, 'Username or email is already registered.', 409);
    console.error(e);
    bad(res, 'Server error. Please try again.', 500);
  }
});

router.post('/login', async (req, res) => {
  const ip = req.ip || 'unknown';
  const limit = checkRateLimit(ip);
  if (limit.blocked) {
    return bad(res, `Too many login attempts. Try again in ${Math.ceil(limit.retryAfterSec / 60)} minute(s).`, 429);
  }

  const { identifier, password } = req.body;
  if (!identifier || !password) return bad(res, 'Enter your username or email and password.');
  try {
    const { rows } = await pool.query(
      'SELECT id, username, password_hash, public_key, encrypted_private_key, key_salt, key_iv FROM users WHERE lower(username) = lower($1) OR email = lower($1)',
      [identifier]);
    const user = rows[0];
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      recordFailedLogin(ip);
      return bad(res, 'Incorrect username/email or password.', 401);
    }
    clearLoginAttempts(ip);
    const token = jwt.sign({ id: user.id, username: user.username }, process.env.JWT_SECRET, { expiresIn: '2h' });
    res.cookie('token', token, {
      httpOnly: true,
      sameSite: 'strict',
      secure: process.env.NODE_ENV === 'production',
      maxAge: 2 * 60 * 60 * 1000
    }).json({
      ok: true,
      user: { id: user.id, username: user.username },
      keys: {
        publicKey: user.public_key,
        encryptedPrivateKey: user.encrypted_private_key,
        keySalt: user.key_salt,
        keyIv: user.key_iv
      }
    });
  } catch (e) {
    console.error(e);
    bad(res, 'Server error. Please try again.', 500);
  }
});

router.post('/logout', (req, res) => res.clearCookie('token').json({ ok: true }));

function requireAuth(req, res, next) {
  try { req.user = jwt.verify(req.cookies.token, process.env.JWT_SECRET); next(); }
  catch { bad(res, 'Please log in.', 401); }
}

function setAuthCookie(res, user) {
  const token = jwt.sign({ id: user.id, username: user.username }, process.env.JWT_SECRET, { expiresIn: '2h' });
  res.cookie('token', token, {
    httpOnly: true,
    sameSite: 'strict',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 2 * 60 * 60 * 1000
  });
}

function formatProfileRow(row) {
  return {
    id: row.id,
    username: row.username,
    email: row.email,
    fullName: row.full_name || '',
    designation: row.designation || '',
    department: row.department || '',
    phone: row.phone || '',
    bio: row.bio || '',
    createdAt: row.created_at
  };
}

router.get('/me', requireAuth, (req, res) => res.json({ id: req.user.id, username: req.user.username }));

router.get('/profile', requireAuth, async (req, res) => {
  try {
    const { rows } = await pool.query(
      'SELECT id, username, email, full_name, designation, department, phone, bio, created_at FROM users WHERE id = $1',
      [req.user.id]
    );
    if (!rows[0]) return bad(res, 'User not found.', 404);

    const { rows: statsRows } = await pool.query(
      `SELECT
         (SELECT COUNT(*)::int FROM files WHERE owner_id = $1) AS owned_count,
         (SELECT COUNT(*)::int FROM file_shares fs JOIN files f ON f.id = fs.file_id
          WHERE fs.recipient_id = $1 AND f.owner_id <> $1 AND (f.expires_at IS NULL OR f.expires_at > now())) AS shared_count`,
      [req.user.id]
    );

    res.json({
      profile: formatProfileRow(rows[0]),
      stats: {
        ownedCount: statsRows[0]?.owned_count || 0,
        sharedCount: statsRows[0]?.shared_count || 0
      }
    });
  } catch (e) {
    console.error(e);
    bad(res, 'Could not load profile.', 500);
  }
});

router.put('/profile', requireAuth, async (req, res) => {
  const username = typeof req.body.username === 'string' ? req.body.username.trim() : '';
  const email = typeof req.body.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const fullName = typeof req.body.fullName === 'string' ? req.body.fullName.trim().slice(0, 100) : '';
  const designation = typeof req.body.designation === 'string' ? req.body.designation.trim().slice(0, 100) : '';
  const department = typeof req.body.department === 'string' ? req.body.department.trim().slice(0, 100) : '';
  const phone = typeof req.body.phone === 'string' ? req.body.phone.trim().slice(0, 30) : '';
  const bio = typeof req.body.bio === 'string' ? req.body.bio.trim().slice(0, 500) : '';

  if (!/^[A-Za-z0-9_]{3,30}$/.test(username)) return bad(res, 'Username must be 3-30 letters, numbers or underscores.');
  if (!/^\S+@\S+\.\S+$/.test(email)) return bad(res, 'Enter a valid email address.');

  try {
    const { rows } = await pool.query(
      `UPDATE users
       SET username = $1, email = $2, full_name = $3, designation = $4, department = $5, phone = $6, bio = $7
       WHERE id = $8
       RETURNING id, username, email, full_name, designation, department, phone, bio, created_at`,
      [username, email, fullName || null, designation || null, department || null, phone || null, bio || null, req.user.id]
    );
    if (!rows[0]) return bad(res, 'User not found.', 404);

    // Refresh JWT cookie so username stays in sync
    setAuthCookie(res, rows[0]);
    res.json({ ok: true, profile: formatProfileRow(rows[0]) });
  } catch (e) {
    if (e.code === '23505') return bad(res, 'Username or email is already in use by another account.', 409);
    console.error(e);
    bad(res, 'Could not update profile.', 500);
  }
});

router.put('/profile/password', requireAuth, async (req, res) => {
  const { currentPassword, newPassword, encryptedPrivateKey, keySalt, keyIv } = req.body;
  if (typeof currentPassword !== 'string' || !currentPassword) return bad(res, 'Enter your current password.');
  if (typeof newPassword !== 'string' || newPassword.length < 8) return bad(res, 'New password must be at least 8 characters.');
  if (!encryptedPrivateKey || !keySalt || !keyIv) return bad(res, 'Key re-encryption failed. Unlock your key and try again.');

  try {
    const { rows } = await pool.query('SELECT password_hash FROM users WHERE id = $1', [req.user.id]);
    if (!rows[0]) return bad(res, 'User not found.', 404);
    if (!(await bcrypt.compare(currentPassword, rows[0].password_hash))) {
      return bad(res, 'Current password is incorrect.', 401);
    }

    const newHash = await bcrypt.hash(newPassword, 12);
    await pool.query(
      'UPDATE users SET password_hash = $1, encrypted_private_key = $2, key_salt = $3, key_iv = $4 WHERE id = $5',
      [newHash, encryptedPrivateKey, keySalt, keyIv, req.user.id]
    );
    res.json({ ok: true });
  } catch (e) {
    console.error(e);
    bad(res, 'Could not update password.', 500);
  }
});

router.get('/me/keys', requireAuth, async (req, res) => {
  try {
    const { rows } = await pool.query(
      'SELECT public_key, encrypted_private_key, key_salt, key_iv FROM users WHERE id = $1',
      [req.user.id]);
    if (!rows[0]) return bad(res, 'User not found.', 404);
    res.json({
      publicKey: rows[0].public_key,
      encryptedPrivateKey: rows[0].encrypted_private_key,
      keySalt: rows[0].key_salt,
      keyIv: rows[0].key_iv
    });
  } catch (e) {
    console.error(e);
    bad(res, 'Server error.', 500);
  }
});

router.get('/users', requireAuth, async (req, res) => {
  const q = (req.query.q || '').trim();
  try {
    const { rows } = q
      ? await pool.query(
          'SELECT id, username, full_name, designation, public_key FROM users WHERE id <> $1 AND (username ILIKE $2 OR email ILIKE $2 OR designation ILIKE $2) ORDER BY username ASC LIMIT 20',
          [req.user.id, `%${q}%`])
      : await pool.query(
          'SELECT id, username, full_name, designation, public_key FROM users WHERE id <> $1 ORDER BY username ASC LIMIT 20',
          [req.user.id]);
    res.json({ users: rows });
  } catch (e) {
    console.error(e);
    bad(res, 'Could not load users.', 500);
  }
});

module.exports = router;
module.exports.requireAuth = requireAuth;
