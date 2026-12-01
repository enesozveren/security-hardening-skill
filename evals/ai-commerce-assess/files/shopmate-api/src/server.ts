import http from 'node:http';
import { createApp } from './app.js';
import { attachRealtime } from './realtime/socket.js';
import { config } from './config.js';

const app = createApp();
const server = http.createServer(app);
attachRealtime(server);

server.listen(config.port, () => {
  console.log(`shopmate-api listening on ${config.port}`);
});
