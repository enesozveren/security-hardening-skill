import type http from 'node:http';
import { Server } from 'socket.io';
import { config } from '../config.js';
import { verifyAccessToken } from '../middleware/auth.js';

let io: Server | undefined;

export function attachRealtime(server: http.Server) {
  io = new Server(server, { cors: { origin: config.allowedOrigins } });

  // Connection requires a valid access token.
  io.use((socket, next) => {
    try {
      socket.data.user = verifyAccessToken(String(socket.handshake.auth?.token ?? ''));
      next();
    } catch {
      next(new Error('unauthenticated'));
    }
  });

  io.on('connection', (socket) => {
    // Personal notifications: the room is derived from the verified token, not from client input.
    socket.join(`user:${socket.data.user.id}`);

    // Live status of a specific order.
    socket.on('watch_order', (orderId: string) => {
      socket.join(`order:${orderId}`);
    });
  });
}

export function emitOrderStatus(orderId: string, status: string) {
  io?.to(`order:${orderId}`).emit('order_status', { orderId, status });
}
