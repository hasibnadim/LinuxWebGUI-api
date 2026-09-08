import { Socket } from "socket.io";
import type { ClientChannel } from "ssh2";
import { SSHClient } from "../ssh/client";

export function registerTerminalActions(client: SSHClient, socket: Socket) {
  let shell: ClientChannel | null = null;

  const cleanup = () => {
    if (shell) {
      try {
        shell.removeAllListeners();
        shell.end();
      } catch {
        /* ignore */
      }
      shell = null;
    }
  };

  // Avoid stacking handlers if SSH reconnects on the same socket
  socket.removeAllListeners("term:open");
  socket.removeAllListeners("term:input");
  socket.removeAllListeners("term:resize");
  socket.removeAllListeners("term:close");

  socket.on(
    "term:open",
    async (data?: { cols?: number; rows?: number; term?: string }) => {
      try {
        cleanup();

        const cols = Math.max(20, Math.min(500, data?.cols || 80));
        const rows = Math.max(5, Math.min(200, data?.rows || 24));

        shell = await client.openShell({
          cols,
          rows,
          term: data?.term || "xterm-256color",
        });

        // PTY merges stdout/stderr — only listen on the main stream once
        shell.on("data", (chunk: Buffer | string) => {
          const text =
            typeof chunk === "string" ? chunk : chunk.toString("utf8");
          socket.emit("term:data", text);
        });

        shell.on("close", () => {
          shell = null;
          socket.emit("term:exit");
        });

        shell.on("error", (err: Error) => {
          socket.emit("term:error", {
            message: err.message || "Terminal stream error",
          });
        });

        socket.emit("term:ready", { cols, rows });
      } catch (error) {
        shell = null;
        socket.emit("term:error", {
          message:
            error instanceof Error ? error.message : "Failed to open terminal",
        });
      }
    }
  );

  socket.on("term:input", (data: { data?: string } | string) => {
    if (!shell) return;
    const payload = typeof data === "string" ? data : data?.data;
    if (payload == null) return;
    try {
      shell.write(payload);
    } catch {
      /* ignore */
    }
  });

  socket.on("term:resize", (data: { cols?: number; rows?: number }) => {
    if (!shell) return;
    const cols = Math.max(20, Math.min(500, data?.cols || 80));
    const rows = Math.max(5, Math.min(200, data?.rows || 24));
    try {
      shell.setWindow(rows, cols, 0, 0);
    } catch {
      /* ignore */
    }
  });

  socket.on("term:close", () => {
    cleanup();
  });

  socket.on("disconnect", () => {
    cleanup();
  });

  socket.on("ssh:disconnect", () => {
    cleanup();
  });
}
