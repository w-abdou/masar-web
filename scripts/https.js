// Cross-platform: start the server over HTTPS (works on Windows, macOS, Linux).
process.env.HTTPS = '1';
require('../server.js');
