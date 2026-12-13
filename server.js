require('dotenv').config();
const express = require('express');
const cookieParser = require('cookie-parser');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const pool = require('./db/pool');

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '1mb' }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

app.get('/api/health', (_req, res) => res.json({ ok: true }));
app.use('/api', require('./routes/auth'));
app.use('/api', require('./routes/files'));

app.use((err, _req, res, _next) => {
  if (err instanceof multer.MulterError) {
    if (err.code === 'LIMIT_FILE_SIZE') return res.status(400).json({ error: 'Each file must be 25 MB or smaller.' });
    if (err.code === 'LIMIT_FILE_COUNT') return res.status(400).json({ error: 'You can upload up to 15 files at a time.' });
    return res.status(400).json({ error: err.message });
  }
  console.error(err);
  res.status(500).json({ error: 'Server error. Please try again.' });
});

// Create/upgrade tables on every start (free Render has no shell for `npm run db:setup`)
pool.query(fs.readFileSync(path.join(__dirname, 'db', 'schema.sql'), 'utf8'))
  .then(() => console.log('Database ready.'))
  .catch(e => console.error('Schema init failed:', e.message));

app.listen(process.env.PORT || 3000, () =>
  console.log('BCC Connect running at http://localhost:' + (process.env.PORT || 3000)));
