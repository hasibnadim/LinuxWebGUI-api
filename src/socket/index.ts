import type { Server as SocketIOServer } from "socket.io";
import { handleSSHCommands } from "./handlers";
import { logger } from "../utils/logger";

export function registerSocketHandlers(io: SocketIOServer): void {
  io.on("connection", (socket) => {
    logger.debug(`Socket connected: ${socket.id}`);

    handleSSHCommands(socket, (sshClient) => {
      socket.on("disconnect", () => {
        void sshClient.disconnect().catch(() => undefined);
        logger.debug(`Socket disconnected: ${socket.id}`);
      });
    });
  });
}
