const fs = require('node:fs');
const key = () => require('node:crypto').randomBytes(32).toString('hex');
if (fs.existsSync('.env'))
  throw Error('Existing .env preserved. See README for the required settings.');
fs.writeFileSync(
  '.env',
  [
    'DB_CONN_STRING=mongodb://127.0.0.1:27017',
    'DB_NAME=AlbumSSD',
    'FRONTEND_ORIGIN=http://localhost:4200',
    'PORT=3001',
    'JWT_SECRET=' + key(),
    'PII_KEY=' + key(),
    'LOOKUP_KEY=' + key(),
    'LASTFM_API_KEY=',
    '',
  ].join('\n'),
  { flag: 'wx', mode: 0o600 },
);
console.log('Created .env. Keep this file private and retain the keys.');
