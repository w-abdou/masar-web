// Deletes the local database, uploads and outbox so the demo data is re-seeded on next start.
const fs = require('fs');
const path = require('path');
const dir = process.env.MASAR_DATA_DIR || path.join(__dirname, '..', 'data');
for (const f of ['masar.db', 'masar.db-wal', 'masar.db-shm', 'outbox.log']) fs.rmSync(path.join(dir, f), { force: true });
fs.rmSync(path.join(dir, 'uploads'), { recursive: true, force: true });
console.log('Local data reset. Run "npm start" to re-create the demo data.');
