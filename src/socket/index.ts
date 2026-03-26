import { Server as SocketIOServer } from "socket.io";
import { handleSSHCommands } from "./handlers";

export function registerSocketHandlers(io: SocketIOServer): void {
  io.on("connection", (socket) => {
    handleSSHCommands(socket, (sshClient) => {
      // Callback can be used for additional initialization if needed
      socket.on("disconnect", async () => {
        await sshClient.disconnect?.();
        console.log("Client disconnected:", socket.id);
      });
    });
  });
}
