const router = require('express').Router();
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const multer = require('multer');
const bcrypt = require('bcryptjs');
const pool = require('../db/pool');
const { requireAuth } = require('./auth');

const UPLOAD_DIR = process.env.UPLOAD_DIR ? path.resolve(process.env.UPLOAD_DIR) : path.join(__dirname, '..', 'uploads');
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const MAX_FILES = 15;
const MAX_FILE_SIZE = 25 * 1024 * 1024; // 25 MB per encrypted file

const ALLOWED_EXTENSIONS = new Set([
  '.jpg', '.jpeg', '.png', '.gif', '.webp',
  '.pdf',
  '.doc', '.docx'
]);

const ALLOWED_MIMES = new Set([
  'image/jpeg', 'image/png', 'image/gif', 'image/webp',
  'application/pdf',
  'application/msword',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
]);

const bad = (res, msg, code = 400) => res.status(code).json({ error: msg });

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, UPLOAD_DIR),
  filename: (_req, _file, cb) => cb(null, `${crypto.randomUUID()}.enc`)
});

const upload = multer({
  storage,
  limits: { files: MAX_FILES, fileSize: MAX_FILE_SIZE }
});

function cleanupDiskFiles(files) {
  for (const f of files || []) {
    if (f && f.path) fs.unlink(f.path, () => {});
  }
}

function isAllowedFile(originalName, mimeType) {
  if (typeof originalName !== 'string' || !originalName.trim()) return false;
  const ext = path.extname(originalName).toLowerCase();
  if (!ALLOWED_EXTENSIONS.has(ext)) return false;
  if (mimeType && !ALLOWED_MIMES.has(mimeType)) return false;
  return true;
}

// Upload 1..15 client-encrypted files with wrapped AES keys for owner (and optional recipients)
router.post('/files', requireAuth, upload.array('files', MAX_FILES), async (req, res) => {
  const uploaded = req.files || [];
  if (uploaded.length === 0) return bad(res, 'Select at least one encrypted file to upload.');

  let metaList;
  try {
    metaList = JSON.parse(req.body.metadata || '[]');
  } catch {
    cleanupDiskFiles(uploaded);
    return bad(res, 'Invalid file metadata.');
  }

  if (!Array.isArray(metaList) || metaList.length !== uploaded.length) {
    cleanupDiskFiles(uploaded);
    return bad(res, 'Metadata count does not match uploaded files.');
  }

  const expiresAtRaw = req.body.expiresAt ? String(req.body.expiresAt).trim() : '';
  let expiresAt = null;
  if (expiresAtRaw) {
    const parsed = new Date(expiresAtRaw);
    if (Number.isNaN(parsed.getTime()) || parsed.getTime() <= Date.now()) {
      cleanupDiskFiles(uploaded);
      return bad(res, 'Expiry date must be in the future.');
    }
    expiresAt = parsed.toISOString();
  }

  const isPublic = req.body.isPublic === 'true';

  const filePassword = req.body.filePassword ? String(req.body.filePassword) : '';
  let filePasswordHash = null;
  if (filePassword) {
    if (filePassword.length < 4) {
      cleanupDiskFiles(uploaded);
      return bad(res, 'Optional file password must be at least 4 characters.');
    }
    filePasswordHash = await bcrypt.hash(filePassword, 10);
  }

  // Validate each file's metadata and collect all recipient IDs
  const allRecipientIds = new Set();
  for (let i = 0; i < metaList.length; i++) {
    const m = metaList[i];
    if (!m || !isAllowedFile(m.originalName, m.mimeType)) {
      cleanupDiskFiles(uploaded);
      return bad(res, 'Only images (JPG, PNG, GIF, WEBP), PDF, and Word documents (.doc, .docx) are allowed.');
    }
    if (!m.iv || typeof m.iv !== 'string') {
      cleanupDiskFiles(uploaded);
      return bad(res, 'Missing encryption IV.');
    }
    if (isPublic && (!m.publicFileKey || typeof m.publicFileKey !== 'string')) {
      cleanupDiskFiles(uploaded);
      return bad(res, 'Missing public file decryption key.');
    }
    if (!Array.isArray(m.wrappedKeys) || !m.wrappedKeys.some(w => Number(w.recipientId) === req.user.id && w.wrappedKey)) {
      cleanupDiskFiles(uploaded);
      return bad(res, 'Owner wrapped key is required for every file.');
    }
    for (const w of m.wrappedKeys) {
      const rid = Number(w.recipientId);
      if (!Number.isInteger(rid) || rid <= 0 || typeof w.wrappedKey !== 'string' || !w.wrappedKey) {
        cleanupDiskFiles(uploaded);
        return bad(res, 'Invalid wrapped key entry.');
      }
      allRecipientIds.add(rid);
    }
  }

  const client = await pool.connect();
  try {
    // Verify all recipients exist
    const idArray = Array.from(allRecipientIds);
    const { rows: foundUsers } = await client.query('SELECT id FROM users WHERE id = ANY($1::int[])', [idArray]);
    if (foundUsers.length !== idArray.length) {
      cleanupDiskFiles(uploaded);
      return bad(res, 'One or more selected recipients do not exist.');
    }

    await client.query('BEGIN');
    const createdIds = [];

    for (let i = 0; i < uploaded.length; i++) {
      const diskFile = uploaded[i];
      const m = metaList[i];
      const cleanOriginal = path.basename(m.originalName).slice(0, 255);
      const displayName = m.displayName ? String(m.displayName).trim().slice(0, 255) : null;
      const sizeBytes = Number.isFinite(Number(m.originalSize)) ? Number(m.originalSize) : diskFile.size;

      const { rows } = await client.query(
        `INSERT INTO files (owner_id, original_name, display_name, stored_name, mime_type, size_bytes, iv, file_password_hash, is_public, public_file_key, expires_at, file_data)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id`,
        [req.user.id, cleanOriginal, displayName || null, diskFile.filename, m.mimeType || 'application/octet-stream', sizeBytes, m.iv, filePasswordHash, isPublic, isPublic ? m.publicFileKey : null, expiresAt, fs.readFileSync(diskFile.path)]
      );
      const fileId = rows[0].id;
      createdIds.push(fileId);

      for (const w of m.wrappedKeys) {
        await client.query(
          `INSERT INTO file_shares (file_id, recipient_id, wrapped_file_key)
           VALUES ($1,$2,$3)
           ON CONFLICT (file_id, recipient_id) DO UPDATE SET wrapped_file_key = EXCLUDED.wrapped_file_key`,
          [fileId, Number(w.recipientId), w.wrappedKey]
        );
      }
    }

    await client.query('COMMIT');
    cleanupDiskFiles(uploaded); // temp copies; the encrypted bytes now live in Postgres
    res.status(201).json({ ok: true, fileIds: createdIds });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    cleanupDiskFiles(uploaded);
    console.error(e);
    bad(res, 'Upload failed. Please try again.', 500);
  } finally {
    client.release();
  }
});

// List owned files and files shared with the current user
router.get('/files', requireAuth, async (req, res) => {
  try {
    const { rows: ownedRows } = await pool.query(
      `SELECT f.id, f.original_name, f.display_name, f.mime_type, f.size_bytes, f.iv,
              (f.file_password_hash IS NOT NULL) AS has_password,
              f.expires_at, f.created_at, fs.wrapped_file_key
       FROM files f
       JOIN file_shares fs ON fs.file_id = f.id AND fs.recipient_id = $1
       WHERE f.owner_id = $1
       ORDER BY f.created_at DESC`,
      [req.user.id]
    );

    const ownedIds = ownedRows.map(r => r.id);
    const sharesByFile = new Map();
    if (ownedIds.length > 0) {
      const { rows: shareRows } = await pool.query(
        `SELECT fs.file_id, u.id AS recipient_id, u.username, fs.created_at
         FROM file_shares fs
         JOIN users u ON u.id = fs.recipient_id
         WHERE fs.file_id = ANY($1::int[]) AND fs.recipient_id <> $2
         ORDER BY u.username ASC`,
        [ownedIds, req.user.id]
      );
      for (const s of shareRows) {
        if (!sharesByFile.has(s.file_id)) sharesByFile.set(s.file_id, []);
        sharesByFile.get(s.file_id).push({ recipientId: s.recipient_id, username: s.username, sharedAt: s.created_at });
      }
    }

    const owned = ownedRows.map(r => ({
      ...r,
      sharedWith: sharesByFile.get(r.id) || []
    }));

    const { rows: shared } = await pool.query(
      `SELECT f.id, f.original_name, f.display_name, f.mime_type, f.size_bytes, f.iv,
              (f.file_password_hash IS NOT NULL) AS has_password,
              f.expires_at, f.created_at, fs.wrapped_file_key, fs.created_at AS shared_at,
              u.username AS owner_username
       FROM file_shares fs
       JOIN files f ON f.id = fs.file_id
       JOIN users u ON u.id = f.owner_id
       WHERE fs.recipient_id = $1 AND f.owner_id <> $1
         AND (f.expires_at IS NULL OR f.expires_at > now())
       ORDER BY fs.created_at DESC`,
      [req.user.id]
    );

    res.json({ owned, shared });
  } catch (e) {
    console.error(e);
    bad(res, 'Could not load files.', 500);
  }
});

// List & search public files (visible to all signed-in BCC Connect users)
router.get('/files/public', requireAuth, async (req, res) => {
  const q = (req.query.q || '').trim();
  try {
    const params = q ? [`%${q}%`] : [];
    const searchClause = q ? 'AND (f.display_name ILIKE $1 OR f.original_name ILIKE $1)' : '';
    const { rows } = await pool.query(
      `SELECT f.id, f.owner_id, u.username AS owner_username, f.original_name, f.display_name,
              f.mime_type, f.size_bytes, f.iv,
              (f.file_password_hash IS NOT NULL) AS has_password,
              CASE WHEN f.file_password_hash IS NULL THEN f.public_file_key ELSE NULL END AS public_file_key,
              f.expires_at, f.created_at
       FROM files f
       JOIN users u ON u.id = f.owner_id
       WHERE f.is_public = true
         AND (f.expires_at IS NULL OR f.expires_at > now())
         ${searchClause}
       ORDER BY f.created_at DESC
       LIMIT 100`,
      params
    );
    res.json({
      files: rows.map(r => ({ ...r, is_owner: r.owner_id === req.user.id }))
    });
  } catch (e) {
    console.error(e);
    bad(res, 'Could not load public files.', 500);
  }
});

// Share a file with another registered user (owner only)
router.post('/files/:id/share', requireAuth, async (req, res) => {
  const fileId = Number(req.params.id);
  const recipientId = Number(req.body.recipientId);
  const wrappedFileKey = req.body.wrappedFileKey;

  if (!Number.isInteger(fileId) || !Number.isInteger(recipientId) || !wrappedFileKey) {
    return bad(res, 'Invalid share request.');
  }
  if (recipientId === req.user.id) return bad(res, 'You already have owner access to this file.');

  try {
    const { rows: fileRows } = await pool.query('SELECT id, owner_id FROM files WHERE id = $1', [fileId]);
    if (!fileRows[0]) return bad(res, 'File not found.', 404);
    if (fileRows[0].owner_id !== req.user.id) return bad(res, 'Only the file owner can share this file.', 403);

    const { rows: userRows } = await pool.query('SELECT id, username FROM users WHERE id = $1', [recipientId]);
    if (!userRows[0]) return bad(res, 'Recipient user not found.', 404);

    await pool.query(
      `INSERT INTO file_shares (file_id, recipient_id, wrapped_file_key)
       VALUES ($1,$2,$3)
       ON CONFLICT (file_id, recipient_id) DO UPDATE SET wrapped_file_key = EXCLUDED.wrapped_file_key`,
      [fileId, recipientId, wrappedFileKey]
    );

    res.json({ ok: true, recipient: userRows[0] });
  } catch (e) {
    console.error(e);
    bad(res, 'Could not share file.', 500);
  }
});

// Revoke a recipient's access (owner only)
router.delete('/files/:id/share/:recipientId', requireAuth, async (req, res) => {
  const fileId = Number(req.params.id);
  const recipientId = Number(req.params.recipientId);
  if (!Number.isInteger(fileId) || !Number.isInteger(recipientId)) return bad(res, 'Invalid request.');
  if (recipientId === req.user.id) return bad(res, 'Cannot revoke owner access.');

  try {
    const { rows } = await pool.query('SELECT owner_id FROM files WHERE id = $1', [fileId]);
    if (!rows[0]) return bad(res, 'File not found.', 404);
    if (rows[0].owner_id !== req.user.id) return bad(res, 'Only the file owner can revoke access.', 403);

    await pool.query('DELETE FROM file_shares WHERE file_id = $1 AND recipient_id = $2', [fileId, recipientId]);
    res.json({ ok: true });
  } catch (e) {
    console.error(e);
    bad(res, 'Could not revoke access.', 500);
  }
});

// Download encrypted file blob (authorized owner, shared recipient, or any signed-in user for public files)
router.post('/files/:id/download', requireAuth, async (req, res) => {
  const fileId = Number(req.params.id);
  if (!Number.isInteger(fileId)) return bad(res, 'Invalid file ID.');

  try {
    const { rows } = await pool.query(
      `SELECT f.stored_name, f.file_data, f.expires_at, f.file_password_hash, f.is_public, f.public_file_key
       FROM files f
       LEFT JOIN file_shares fs ON fs.file_id = f.id AND fs.recipient_id = $2
       WHERE f.id = $1 AND (fs.recipient_id IS NOT NULL OR f.is_public = true)`,
      [fileId, req.user.id]
    );
    const file = rows[0];
    if (!file) return bad(res, 'File not found or access denied.', 403);
    if (file.expires_at && new Date(file.expires_at) <= new Date()) {
      return bad(res, 'This file has expired.', 410);
    }
    if (file.file_password_hash) {
      const provided = req.body && req.body.filePassword ? String(req.body.filePassword) : '';
      if (!provided || !(await bcrypt.compare(provided, file.file_password_hash))) {
        return bad(res, 'File password is required or incorrect.', 403);
      }
    }

    let data = file.file_data;
    if (!data) { // legacy rows saved before the DB-storage fix
      const filePath = path.join(UPLOAD_DIR, path.basename(file.stored_name));
      if (!fs.existsSync(filePath)) return bad(res, 'This file was lost when the server restarted. Please delete it and upload it again.', 404);
      data = fs.readFileSync(filePath);
    }

    res.setHeader('Content-Type', 'application/octet-stream');
    if (file.is_public && file.public_file_key) {
      res.setHeader('X-File-Key', file.public_file_key);
    }
    res.end(data);
  } catch (e) {
    console.error(e);
    bad(res, 'Download failed.', 500);
  }
});

// Delete a file (owner only)
router.delete('/files/:id', requireAuth, async (req, res) => {
  const fileId = Number(req.params.id);
  if (!Number.isInteger(fileId)) return bad(res, 'Invalid file ID.');

  try {
    const { rows } = await pool.query('SELECT owner_id, stored_name FROM files WHERE id = $1', [fileId]);
    if (!rows[0]) return bad(res, 'File not found.', 404);
    if (rows[0].owner_id !== req.user.id) return bad(res, 'Only the file owner can delete this file.', 403);

    await pool.query('DELETE FROM files WHERE id = $1', [fileId]);
    const filePath = path.join(UPLOAD_DIR, path.basename(rows[0].stored_name));
    fs.unlink(filePath, () => {});
    res.json({ ok: true });
  } catch (e) {
    console.error(e);
    bad(res, 'Could not delete file.', 500);
  }
});

module.exports = router;
