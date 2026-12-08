require('dotenv').config();
const { Pool } = require('pg');

const dbUrl = process.env.DATABASE_URL || '';
const isLocal = !dbUrl || /localhost|127\.0\.0\.1/.test(dbUrl);

module.exports = new Pool({
  connectionString: dbUrl,
  ssl: isLocal ? false : { rejectUnauthorized: false }
});
