'use strict';
/**
 * Development mailer. There is no real SMTP server, so every email is printed
 * to the server console and appended to data/outbox.log. Open the link from
 * there to verify an account or reset a password.
 */
const fs = require('fs');
const path = require('path');

function createMailer(config) {
  const file = path.join(config.dataDir, 'outbox.log');
  const sent = []; // in-memory copy, used by the automated tests

  function send(to, subject, body) {
    const msg = { to, subject, body, at: new Date().toISOString() };
    sent.push(msg);
    if (sent.length > 200) sent.shift();
    const text = `\n=== EMAIL ${msg.at} ===\nTo: ${to}\nSubject: ${subject}\n\n${body}\n`;
    fs.appendFileSync(file, text, { mode: 0o600 });
    if (config.logToConsole) console.log(text);
  }

  return { send, sent };
}

module.exports = { createMailer };
