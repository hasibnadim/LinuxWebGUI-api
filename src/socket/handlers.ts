import { Socket } from "socket.io";
import { SSHClient } from "../ssh/client";
import { executeCommand } from "../ssh/actions";
import { registerSystemActions } from "./system.action";

export function handleSSHCommands(
  socket: Socket,
  cb: (sshClient: SSHClient) => void,
): void {
  let sshClient: SSHClient | null = null;

  socket.on("ssh:connect", async (data) => {
    try {
      const { host, port, username, password, privateKey } = data;
      sshClient = new SSHClient();
      await sshClient.connect({
        host,
        port: port || 22,
        username,
        password,
        privateKey,
      });
      registerSystemActions(sshClient, socket);

      socket.emit("ssh:connected", { success: true });
      cb(sshClient);
    } catch {
      socket.emit("ssh:error", {
        message:
          "Failed to connect to SSH server. please check your credentials and 'openssh-server' package is installed",
      });
    }
  });

  socket.on("ssh:action:listActions", () => {   
    const all = socket
      .eventNames()
      .filter((event) => String(event).startsWith("ssh:action:"));
    socket.emit("ssh:action:message", all);
  });


  socket.on("ssh:execute", async (data) => {
    try {
      if (!sshClient) {
        throw new Error("SSH client not connected");
      }

      const { command } = data;
      const result = await executeCommand(sshClient, command);

      socket.emit("ssh:output", {
        command,
        stdout: result.stdout,
        stderr: result.stderr,
        exitCode: result.exitCode,
      });
    } catch (error) {
      socket.emit("ssh:error", {
        message: error instanceof Error ? error.message : String(error),
      });
    }
  });

  socket.on("ssh:disconnect", async () => {
    try {
      if (sshClient) {
        await sshClient.disconnect();
        sshClient = null;
      }
      socket.emit("ssh:disconnected", { success: true });
    } catch (error) {
      socket.emit("ssh:error", {
        message: error instanceof Error ? error.message : String(error),
      });
    }
  });
}
