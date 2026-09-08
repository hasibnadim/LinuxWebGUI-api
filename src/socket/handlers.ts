import type { Socket } from "socket.io";
import { SSHClient } from "../ssh/client";
import { logger } from "../utils/logger";
import { clearActionListeners } from "../utils/socket";
import { errorMessage } from "../utils/sudo";
import { registerSystemActions } from "./system.action";
import { registerNetworkActions } from "./network.action";
import { registerWebserverActions } from "./webserver.action";
import { registerFsActions } from "./fs.action";
import { registerDatabaseActions } from "./database.action";
import { registerTerminalActions } from "./terminal.action";
import { registerRuntimeActions } from "./runtime.action";
import { registerDockerActions } from "./docker.action";

type ConnectPayload = {
  host?: string;
  port?: number;
  username?: string;
  password?: string;
  privateKey?: string;
};

function registerDomainActions(client: SSHClient, socket: Socket): void {
  clearActionListeners(socket);
  registerSystemActions(client, socket);
  registerNetworkActions(client, socket);
  registerWebserverActions(client, socket);
  registerDatabaseActions(client, socket);
  registerRuntimeActions(client, socket);
  registerDockerActions(client, socket);
  registerFsActions(client, socket);
  registerTerminalActions(client, socket);
}

export function handleSSHCommands(
  socket: Socket,
  onReady: (sshClient: SSHClient) => void
): void {
  let sshClient: SSHClient | null = null;

  socket.on("ssh:connect", async (data: ConnectPayload) => {
    try {
      const host = data?.host?.trim();
      const username = data?.username?.trim();
      if (!host || !username) {
        socket.emit("ssh:error", {
          message: "Host and username are required",
        });
        return;
      }

      if (sshClient) {
        await sshClient.disconnect().catch(() => undefined);
        sshClient = null;
      }

      sshClient = new SSHClient();
      logger.info(`SSH connecting ${username}@${host}:${data.port || 22}`);

      await sshClient.connect({
        host,
        port: data.port || 22,
        username,
        ...(data.password ? { password: data.password } : {}),
        ...(data.privateKey ? { privateKey: data.privateKey } : {}),
      });

      registerDomainActions(sshClient, socket);
      socket.emit("ssh:connected", { success: true });
      onReady(sshClient);
    } catch (error) {
      logger.warn(`SSH connect failed: ${errorMessage(error)}`);
      sshClient = null;
      socket.emit("ssh:error", {
        message:
          "Failed to connect to SSH server. Check credentials and that openssh-server is installed.",
      });
    }
  });

  socket.on("ssh:action:listActions", () => {
    const all = socket
      .eventNames()
      .map(String)
      .filter((event) => event.startsWith("ssh:action:"));
    socket.emit("ssh:action:message", all);
  });

  socket.on("ssh:execute", async (data: { command?: string }) => {
    try {
      if (!sshClient) throw new Error("SSH client not connected");
      const command = data?.command;
      if (!command) throw new Error("Command is required");

      const result = await sshClient.executeCommand(command);
      socket.emit("ssh:output", {
        command,
        stdout: result.stdout,
        stderr: result.stderr,
        exitCode: result.exitCode,
      });
    } catch (error) {
      socket.emit("ssh:error", { message: errorMessage(error) });
    }
  });

  socket.on("ssh:disconnect", async () => {
    try {
      if (sshClient) {
        await sshClient.disconnect();
        sshClient = null;
      }
      clearActionListeners(socket);
      socket.emit("ssh:disconnected", { success: true });
    } catch (error) {
      socket.emit("ssh:error", { message: errorMessage(error) });
    }
  });
}
