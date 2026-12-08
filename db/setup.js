const fs = require('fs');
const path = require('path');
const pool = require('./pool');
pool.query(fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8'))
  .then(() => { console.log('Database tables are ready.'); return pool.end(); })
  .catch(e => { console.error('Setup failed:', e.message); process.exit(1); });
