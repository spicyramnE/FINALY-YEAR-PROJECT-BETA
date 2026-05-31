import { io } from 'socket.io-client';

const SOCKET_URL = 'http://localhost:8000';

export const socket = io(SOCKET_URL, {
  autoConnect: true,
  reconnection: true,
});

export const subscribeToAttacks = (callback) => {
  socket.on('new_attack', callback);
  return () => socket.off('new_attack', callback);
};
