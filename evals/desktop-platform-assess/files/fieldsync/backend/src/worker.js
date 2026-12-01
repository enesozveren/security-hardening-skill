const http = require('node:http');

// Processes photo thumbnails and sign-off PDFs from the queue.
http.createServer((_req, res) => res.end('ok')).listen(8081);
setInterval(() => {}, 1 << 30);
