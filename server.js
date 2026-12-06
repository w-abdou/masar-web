'use strict';
/**
 * Start Masar.
 *   npm start          → http://localhost:3000
 *   npm run start:https → https://localhost:3443 (self-signed certificate, SR8 demo)
 */
const fs = require('fs');
const path = require('path');
const http = require('http');
const https = require('https');
const { createApp } = require('./src/app');

async function loadOrCreateCert(dir) {
  const keyFile = path.join(dir, 'tls-key.pem');
  const certFile = path.join(dir, 'tls-cert.pem');
  if (fs.existsSync(keyFile) && fs.existsSync(certFile)) {
    return { key: fs.readFileSync(keyFile), cert: fs.readFileSync(certFile) };
  }
  const selfsigned = require('selfsigned');
  const pems = await selfsigned.generate([{ name: 'commonName', value: 'localhost' }], {
    keySize: 2048, days: 365, algorithm: 'sha256',
    extensions: [{ name: 'subjectAltName', altNames: [{ type: 2, value: 'localhost' }, { type: 7, ip: '127.0.0.1' }] }],
  });
  fs.writeFileSync(keyFile, pems.private, { mode: 0o600 });
  fs.writeFileSync(certFile, pems.cert);
  return { key: pems.private, cert: pems.cert };
}

(async () => {
  const useHttps = process.env.HTTPS === '1';
  if (useHttps && !process.env.PORT) process.env.PORT = '3443';
  const { app, ctx } = createApp();
  const { port } = ctx.config;
  let server;
  if (useHttps) {
    const tls = await loadOrCreateCert(ctx.config.dataDir);
    server = https.createServer({ ...tls, minVersion: 'TLSv1.2' }, app);
  } else {
    server = http.createServer(app);
  }
  server.headersTimeout = 20000;
  server.requestTimeout = 30000;
  server.listen(port, '127.0.0.1', () => {
    console.log(`\nMasar is running at ${ctx.config.publicUrl}`);
    console.log('Demo accounts: mohamed@example.com / sara@example.com  (Masar#Citizen2026)');
    console.log('               admin@example.com                       (Station#Control2026)');
    console.log('Emails (verification / reset links) are printed here and saved to data/outbox.log\n');
  });
})();
