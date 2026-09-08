import { Socket } from "socket.io";
import { SSHClient } from "../ssh/client";
import { shellQuote as escapeShell } from "../utils/shell";
import {
  isPermissionError,
  isSudoAuthError,
  type SudoPayload,
} from "../utils/sudo";
import { emitFailure } from "../utils/socket";

const MAX_UPLOAD_BYTES = 50 * 1024 * 1024;
const MAX_TEXT_READ_BYTES = 2 * 1024 * 1024;

function joinPath(dir: string, name: string): string {
  if (dir === "/") return `/${name}`;
  return `${dir.replace(/\/$/, "")}/${name}`;
}

function emitError(socket: Socket, event: string, error: unknown) {
  emitFailure(socket, event, error);
}

async function runCmd(
  client: SSHClient,
  command: string,
  sudoPassword?: string
): Promise<{
  stdout: string;
  stderr: string;
  exitCode: number;
  needsSudo: boolean;
}> {
  // Force English diagnostics so permission detection is reliable
  const cmd = `export LC_ALL=C; ${command}`;

  if (sudoPassword) {
    const result = await client.executeSudoCommand(cmd, sudoPassword);
    const authFail = isSudoAuthError(result.stderr) || isSudoAuthError(result.stdout);
    const combined = `${result.stderr}\n${result.stdout}`;
    return {
      ...result,
      needsSudo: authFail,
      stderr: authFail
        ? result.stderr ||
          result.stdout ||
          "Invalid sudo password or sudo access denied"
        : result.stderr ||
          (result.exitCode !== 0 && isPermissionError(combined)
            ? combined.trim()
            : result.stderr),
    };
  }

  const result = await client.executeCommand(cmd);
  const combined = `${result.stderr}\n${result.stdout}`;
  if (result.exitCode !== 0 && isPermissionError(combined)) {
    return { ...result, needsSudo: true };
  }
  // Sparse failures on mutating commands (empty/odd stderr) — offer elevation
  // unless the error clearly is not a permission issue.
  if (
    result.exitCode !== 0 &&
    /\b(rm|mv|cp|mkdir|touch|chmod|chown|ln|tar|tee|install)\b/.test(command) &&
    !/no such file|not a directory|invalid|already exists|read-only file system/i.test(
      combined
    )
  ) {
    return {
      ...result,
      needsSudo: true,
      stderr:
        result.stderr.trim() ||
        result.stdout.trim() ||
        "Permission denied — sudo may be required",
    };
  }
  return { ...result, needsSudo: false };
}

export function registerFsActions(client: SSHClient, socket: Socket) {
  socket.on(
    "fs:action:list",
    async (data: { path?: string } & SudoPayload) => {
      const event = "fs:action:list";
      try {
        const path = data?.path || "/";
        const result = await runCmd(
          client,
          `ls -la --color=never --time-style=long-iso ${escapeShell(path)}`,
          data?.sudoPassword
        );

        if (result.needsSudo && !data?.sudoPassword) {
          socket.emit(event, {
            success: false,
            needsSudo: true,
            error: result.stderr.trim() || "Permission denied — sudo required",
          });
          return;
        }

        if (result.exitCode !== 0) {
          const errText =
            result.stderr.trim() ||
            result.stdout.trim() ||
            `Failed to list directory: ${path}`;
          socket.emit(event, {
            success: false,
            needsSudo:
              result.needsSudo ||
              isPermissionError(errText) ||
              /cannot open directory|cannot access/i.test(errText),
            error: errText,
          });
          return;
        }

        const cleaned = result.stdout
          .replace(/\r/g, "")
          .replace(/\x1B\[[0-?]*[ -/]*[@-~]/g, "");
        const lines = cleaned.split("\n").filter(Boolean);
        const files = lines
          .map((line) => {
            const parts = line.split(/\s+/);
            if (parts.length < 8) return null;
            const perms = parts[0] ?? "";
            // Accept normal + SELinux/ACL suffixes (e.g. drwxr-xr-x.)
            if (!/^[-dlcbps]/i.test(perms)) return null;
            const isDir = perms.startsWith("d");
            const isLink = perms.startsWith("l");
            const size = parseInt(parts[4] ?? "0", 10) || 0;
            const owner = parts[2] || "";
            const group = parts[3] || "";
            const mtime = `${parts[5] ?? ""} ${parts[6] ?? ""}`.trim();
            const name = parts.slice(7).join(" ").replace(/ -> .*$/, "");
            if (!name || name === "." || name === "..") return null;
            return {
              name,
              isDir,
              isLink,
              // Directories: size unknown until user clicks the eye button (-1)
              size: isDir ? -1 : size,
              mtime,
              permissions: perms,
              owner,
              group,
            };
          })
          .filter(Boolean);

        socket.emit(event, { success: true, data: { path, files } });
      } catch (error) {
        emitError(socket, event, error);
      }
    }
  );

  socket.on(
    "fs:action:read",
    async (data: { path?: string } & SudoPayload) => {
      const event = "fs:action:read";
      try {
        const path = data?.path;
        if (!path) {
          socket.emit(event, { success: false, error: "Path is required" });
          return;
        }

        const sizeRes = await runCmd(
          client,
          `stat -c%s ${escapeShell(path)} 2>/dev/null || wc -c < ${escapeShell(path)}`,
          data?.sudoPassword
        );
        if (sizeRes.needsSudo && !data?.sudoPassword) {
          socket.emit(event, {
            success: false,
            needsSudo: true,
            error: "Permission denied — sudo required to read this file",
          });
          return;
        }

        const size = parseInt(sizeRes.stdout.trim(), 10) || 0;
        if (size > MAX_TEXT_READ_BYTES) {
          socket.emit(event, {
            success: false,
            error: `File too large to edit in browser (${size} bytes). Download it instead.`,
          });
          return;
        }

        const result = await runCmd(
          client,
          `cat ${escapeShell(path)}`,
          data?.sudoPassword
        );
        if (result.needsSudo && !data?.sudoPassword) {
          socket.emit(event, {
            success: false,
            needsSudo: true,
            error: "Permission denied — sudo required",
          });
          return;
        }
        if (result.exitCode !== 0) {
          socket.emit(event, {
            success: false,
            needsSudo: result.needsSudo,
            error: result.stderr.trim() || "Failed to read file",
          });
          return;
        }

        socket.emit(event, {
          success: true,
          data: { content: result.stdout ?? "", path },
        });
      } catch (error) {
        emitError(socket, event, error);
      }
    }
  );

  socket.on(
    "fs:action:write",
    async (data: { path?: string; content?: string } & SudoPayload) => {
      const event = "fs:action:write";
      try {
        const { path, content = "", sudoPassword } = data || {};
        if (!path) {
          socket.emit(event, { success: false, error: "Path is required" });
          return;
        }

        const buffer = Buffer.from(content, "utf-8");
        if (buffer.length > MAX_TEXT_READ_BYTES) {
          socket.emit(event, {
            success: false,
            error: "Content exceeds maximum editable size",
          });
          return;
        }

        if (sudoPassword) {
          const b64 = buffer.toString("base64");
          const result = await runCmd(
            client,
            `echo '${b64}' | base64 -d > ${escapeShell(path)}`,
            sudoPassword
          );
          socket.emit(event, {
            success: result.exitCode === 0,
            needsSudo: result.needsSudo,
            error:
              result.exitCode === 0
                ? undefined
                : result.stderr.trim() || "Failed to write file",
            data: null,
          });
          return;
        }

        try {
          await client.sftpWriteFile(path, buffer);
          socket.emit(event, { success: true, data: null });
        } catch (error) {
          if (isPermissionError("", error)) {
            socket.emit(event, {
              success: false,
              needsSudo: true,
              error: "Permission denied — sudo required to write this file",
            });
            return;
          }
          throw error;
        }
      } catch (error) {
        emitError(socket, event, error);
      }
    }
  );

  const simplePathAction = (
    event: string,
    buildCmd: (data: Record<string, unknown>) => string | null,
    failMsg: string
  ) => {
    socket.on(event, async (data: Record<string, unknown> & SudoPayload) => {
      try {
        const cmd = buildCmd(data || {});
        if (!cmd) {
          socket.emit(event, { success: false, error: "Invalid parameters" });
          return;
        }
        const result = await runCmd(client, cmd, data?.sudoPassword);
        if (result.needsSudo && !data?.sudoPassword) {
          socket.emit(event, {
            success: false,
            needsSudo: true,
            error: result.stderr.trim() || `Permission denied — sudo required`,
          });
          return;
        }
        socket.emit(event, {
          success: result.exitCode === 0,
          needsSudo: result.needsSudo,
          error:
            result.exitCode === 0
              ? undefined
              : result.stderr.trim() || failMsg,
          data: null,
        });
      } catch (error) {
        emitError(socket, event, error);
      }
    });
  };

  simplePathAction(
    "fs:action:mkdir",
    (d) => (d.path ? `mkdir -p ${escapeShell(String(d.path))}` : null),
    "Failed to create directory"
  );

  simplePathAction(
    "fs:action:touch",
    (d) => (d.path ? `touch ${escapeShell(String(d.path))}` : null),
    "Failed to create file"
  );

  simplePathAction(
    "fs:action:delete",
    (d) => {
      const paths = (d.paths as string[]) || [];
      if (!paths.length) return null;
      return `rm -rf ${paths.map(escapeShell).join(" ")}`;
    },
    "Failed to delete"
  );

  simplePathAction(
    "fs:action:rename",
    (d) =>
      d.oldPath && d.newPath
        ? `mv ${escapeShell(String(d.oldPath))} ${escapeShell(String(d.newPath))}`
        : null,
    "Failed to rename"
  );

  simplePathAction(
    "fs:action:copy",
    (d) =>
      d.src && d.dest
        ? `cp -a ${escapeShell(String(d.src))} ${escapeShell(String(d.dest))}`
        : null,
    "Failed to copy"
  );

  simplePathAction(
    "fs:action:move",
    (d) =>
      d.src && d.dest
        ? `mv ${escapeShell(String(d.src))} ${escapeShell(String(d.dest))}`
        : null,
    "Failed to move"
  );

  simplePathAction(
    "fs:action:compress",
    (d) => {
      const paths = (d.paths as string[]) || [];
      const destArchive = d.destArchive as string;
      if (!paths.length || !destArchive) return null;
      return `tar -czf ${escapeShell(destArchive)} ${paths.map(escapeShell).join(" ")}`;
    },
    "Failed to compress"
  );

  socket.on(
    "fs:action:extract",
    async (
      data: {
        archivePath?: string;
        destDir?: string;
      } & SudoPayload
    ) => {
      const event = "fs:action:extract";
      try {
        const { archivePath, destDir, sudoPassword } = data || {};
        if (!archivePath || !destDir) {
          socket.emit(event, {
            success: false,
            error: "archivePath and destDir are required",
          });
          return;
        }

        let cmd: string;
        if (/\.(tar\.gz|tgz)$/i.test(archivePath)) {
          cmd = `tar -xzf ${escapeShell(archivePath)} -C ${escapeShell(destDir)}`;
        } else if (/\.tar$/i.test(archivePath)) {
          cmd = `tar -xf ${escapeShell(archivePath)} -C ${escapeShell(destDir)}`;
        } else if (/\.zip$/i.test(archivePath)) {
          cmd = `unzip -o ${escapeShell(archivePath)} -d ${escapeShell(destDir)}`;
        } else if (/\.gz$/i.test(archivePath) && !/\.tar\.gz$/i.test(archivePath)) {
          cmd = `gunzip -k -f ${escapeShell(archivePath)}`;
        } else {
          cmd = `tar -xzf ${escapeShell(archivePath)} -C ${escapeShell(destDir)}`;
        }

        const result = await runCmd(client, cmd, sudoPassword);
        if (result.needsSudo && !sudoPassword) {
          socket.emit(event, {
            success: false,
            needsSudo: true,
            error: "Permission denied — sudo required",
          });
          return;
        }
        socket.emit(event, {
          success: result.exitCode === 0,
          needsSudo: result.needsSudo,
          error:
            result.exitCode === 0
              ? undefined
              : result.stderr.trim() || "Failed to extract",
          data: null,
        });
      } catch (error) {
        emitError(socket, event, error);
      }
    }
  );

  socket.on(
    "fs:action:download",
    async (data: { path?: string } & SudoPayload) => {
      const event = "fs:action:download";
      try {
        const path = data?.path;
        if (!path) {
          socket.emit(event, { success: false, error: "Path is required" });
          return;
        }

        if (data?.sudoPassword) {
          const result = await runCmd(
            client,
            `base64 ${escapeShell(path)}`,
            data.sudoPassword
          );
          if (result.exitCode !== 0) {
            socket.emit(event, {
              success: false,
              needsSudo: result.needsSudo,
              error: result.stderr.trim() || "Failed to download",
            });
            return;
          }
          const b64 = result.stdout.replace(/\s+/g, "");
          if (Buffer.from(b64, "base64").length > MAX_UPLOAD_BYTES) {
            socket.emit(event, {
              success: false,
              error: `File exceeds ${MAX_UPLOAD_BYTES / (1024 * 1024)}MB download limit`,
            });
            return;
          }
          const name = path.split("/").filter(Boolean).pop() || "download";
          socket.emit(event, {
            success: true,
            data: { name, content: b64 },
          });
          return;
        }

        try {
          const content = await client.sftpReadFile(path);
          if (content.length > MAX_UPLOAD_BYTES) {
            socket.emit(event, {
              success: false,
              error: `File exceeds ${MAX_UPLOAD_BYTES / (1024 * 1024)}MB download limit`,
            });
            return;
          }
          const name = path.split("/").filter(Boolean).pop() || "download";
          socket.emit(event, {
            success: true,
            data: { name, content: content.toString("base64") },
          });
        } catch (error) {
          if (isPermissionError("", error)) {
            socket.emit(event, {
              success: false,
              needsSudo: true,
              error: "Permission denied — sudo required to download",
            });
            return;
          }
          throw error;
        }
      } catch (error) {
        emitError(socket, event, error);
      }
    }
  );

  socket.on(
    "fs:action:upload",
    async (
      data: {
        path?: string;
        fileName?: string;
        contentBase64?: string;
      } & SudoPayload
    ) => {
      const event = "fs:action:upload";
      try {
        const { path, fileName, contentBase64, sudoPassword } = data || {};
        if (!path || !fileName || contentBase64 == null) {
          socket.emit(event, {
            success: false,
            error: "path, fileName, and contentBase64 are required",
          });
          return;
        }

        const content = Buffer.from(contentBase64, "base64");
        if (content.length > MAX_UPLOAD_BYTES) {
          socket.emit(event, {
            success: false,
            error: `File exceeds ${MAX_UPLOAD_BYTES / (1024 * 1024)}MB upload limit`,
          });
          return;
        }

        const remotePath = joinPath(path, fileName);

        if (sudoPassword) {
          // chunk large files would be better; for now single write via base64
          const result = await runCmd(
            client,
            `echo '${contentBase64}' | base64 -d > ${escapeShell(remotePath)}`,
            sudoPassword
          );
          socket.emit(event, {
            success: result.exitCode === 0,
            needsSudo: result.needsSudo,
            error:
              result.exitCode === 0
                ? undefined
                : result.stderr.trim() || "Failed to upload",
            data: null,
          });
          return;
        }

        try {
          await client.sftpWriteFile(remotePath, content);
          socket.emit(event, { success: true, data: null });
        } catch (error) {
          if (isPermissionError("", error)) {
            socket.emit(event, {
              success: false,
              needsSudo: true,
              error: "Permission denied — sudo required to upload here",
            });
            return;
          }
          throw error;
        }
      } catch (error) {
        emitError(socket, event, error);
      }
    }
  );

  // Progressive folder disk usage (sum of all contents). Emits one progress
  // event per folder so the UI can update the size column without blocking list.
  socket.on(
    "fs:action:dirSizes",
    async (
      data: {
        path?: string;
        names?: string[];
        requestId?: string;
      } & SudoPayload
    ) => {
      const event = "fs:action:dirSizes";
      const progressEvent = "fs:action:dirSizes:progress";
      const requestId = data?.requestId;
      try {
        const parent = data?.path || "/";
        const names = (data?.names || []).filter(Boolean);
        if (!names.length) {
          socket.emit(event, {
            success: true,
            requestId,
            data: { path: parent, sizes: [] },
          });
          return;
        }

        const sizes: Array<{ name: string; size: number | null }> = [];

        for (const name of names) {
          const full = joinPath(parent, name);
          const duRes = await runCmd(
            client,
            `timeout 90 du -sb ${escapeShell(full)} 2>/dev/null | cut -f1`,
            data?.sudoPassword
          );

          if (duRes.needsSudo && !data?.sudoPassword) {
            socket.emit(event, {
              success: false,
              needsSudo: true,
              requestId,
              error:
                "Permission denied — sudo required to calculate folder sizes",
            });
            return;
          }

          const size = parseInt(duRes.stdout.trim(), 10);
          const value = Number.isFinite(size) && size >= 0 ? size : null;
          sizes.push({ name, size: value });
          socket.emit(progressEvent, {
            path: parent,
            name,
            size: value,
            requestId,
          });
        }

        socket.emit(event, {
          success: true,
          requestId,
          data: { path: parent, sizes },
        });
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        socket.emit(event, {
          success: false,
          requestId,
          needsSudo: isPermissionError("", error),
          error: message,
        });
      }
    }
  );

  socket.on(
    "fs:action:stat",
    async (data: { path?: string } & SudoPayload) => {
      const event = "fs:action:stat";
      try {
        const path = data?.path;
        if (!path) {
          socket.emit(event, { success: false, error: "Path is required" });
          return;
        }
        const result = await runCmd(
          client,
          `stat -c '%n|%F|%s|%a|%A|%U|%G|%u|%g|%X|%Y|%Z|%i|%h|%d' ${escapeShell(path)} 2>/dev/null; readlink -f ${escapeShell(path)} 2>/dev/null; file -b ${escapeShell(path)} 2>/dev/null`,
          data?.sudoPassword
        );
        if (result.needsSudo && !data?.sudoPassword) {
          socket.emit(event, {
            success: false,
            needsSudo: true,
            error: "Permission denied — sudo required",
          });
          return;
        }
        if (result.exitCode !== 0 && !result.stdout.trim()) {
          socket.emit(event, {
            success: false,
            error: result.stderr.trim() || "Failed to stat file",
          });
          return;
        }

        const lines = result.stdout.trim().split("\n");
        const parts = (lines[0] || "").split("|");
        const typeLabel = (parts[1] || "").toLowerCase();
        let size = parseInt(parts[2] || "0", 10) || 0;
        // For directories, report recursive disk usage instead of inode metadata size
        if (typeLabel.includes("directory")) {
          const duRes = await runCmd(
            client,
            `timeout 30 du -sb ${escapeShell(path)} 2>/dev/null | cut -f1`,
            data?.sudoPassword
          );
          const duSize = parseInt(duRes.stdout.trim(), 10);
          if (Number.isFinite(duSize) && duSize >= 0) size = duSize;
        }
        socket.emit(event, {
          success: true,
          data: {
            path: parts[0] || path,
            type: parts[1] || "",
            size,
            modeOctal: parts[3] || "",
            modeHuman: parts[4] || "",
            owner: parts[5] || "",
            group: parts[6] || "",
            uid: parts[7] || "",
            gid: parts[8] || "",
            atime: parseInt(parts[9] || "0", 10) * 1000,
            mtime: parseInt(parts[10] || "0", 10) * 1000,
            ctime: parseInt(parts[11] || "0", 10) * 1000,
            inode: parts[12] || "",
            links: parts[13] || "",
            device: parts[14] || "",
            realPath: lines[1] || path,
            fileType: lines[2] || "",
          },
        });
      } catch (error) {
        emitError(socket, event, error);
      }
    }
  );

  socket.on(
    "fs:action:chmod",
    async (
      data: { path?: string; mode?: string; recursive?: boolean } & SudoPayload
    ) => {
      const event = "fs:action:chmod";
      try {
        const { path, mode, recursive, sudoPassword } = data || {};
        if (!path || !mode || !/^[0-7]{3,4}$/.test(mode)) {
          socket.emit(event, {
            success: false,
            error: "Valid path and octal mode (e.g. 755) are required",
          });
          return;
        }
        const result = await runCmd(
          client,
          `chmod ${recursive ? "-R " : ""}${mode} ${escapeShell(path)}`,
          sudoPassword
        );
        if (result.needsSudo && !sudoPassword) {
          socket.emit(event, {
            success: false,
            needsSudo: true,
            error: "Permission denied — sudo required to change permissions",
          });
          return;
        }
        socket.emit(event, {
          success: result.exitCode === 0,
          needsSudo: result.needsSudo,
          error:
            result.exitCode === 0
              ? undefined
              : result.stderr.trim() || "chmod failed",
          data: null,
        });
      } catch (error) {
        emitError(socket, event, error);
      }
    }
  );

  socket.on(
    "fs:action:chown",
    async (
      data: {
        path?: string;
        owner?: string;
        recursive?: boolean;
      } & SudoPayload
    ) => {
      const event = "fs:action:chown";
      try {
        const { path, owner, recursive, sudoPassword } = data || {};
        if (!path || !owner || !/^[a-zA-Z0-9._-]+(:[a-zA-Z0-9._-]+)?$/.test(owner)) {
          socket.emit(event, {
            success: false,
            error: "Valid path and owner (user or user:group) are required",
          });
          return;
        }
        const result = await runCmd(
          client,
          `chown ${recursive ? "-R " : ""}${owner} ${escapeShell(path)}`,
          sudoPassword
        );
        if (result.needsSudo && !sudoPassword) {
          socket.emit(event, {
            success: false,
            needsSudo: true,
            error: "Permission denied — sudo required to change ownership",
          });
          return;
        }
        socket.emit(event, {
          success: result.exitCode === 0,
          needsSudo: result.needsSudo,
          error:
            result.exitCode === 0
              ? undefined
              : result.stderr.trim() || "chown failed",
          data: null,
        });
      } catch (error) {
        emitError(socket, event, error);
      }
    }
  );

  socket.on(
    "fs:action:symlink",
    async (data: { target?: string; linkPath?: string } & SudoPayload) => {
      const event = "fs:action:symlink";
      try {
        const { target, linkPath, sudoPassword } = data || {};
        if (!target || !linkPath) {
          socket.emit(event, {
            success: false,
            error: "target and linkPath are required",
          });
          return;
        }
        const result = await runCmd(
          client,
          `ln -sfn ${escapeShell(target)} ${escapeShell(linkPath)}`,
          sudoPassword
        );
        if (result.needsSudo && !sudoPassword) {
          socket.emit(event, {
            success: false,
            needsSudo: true,
            error: "Permission denied — sudo required",
          });
          return;
        }
        socket.emit(event, {
          success: result.exitCode === 0,
          needsSudo: result.needsSudo,
          error:
            result.exitCode === 0
              ? undefined
              : result.stderr.trim() || "Failed to create symlink",
          data: null,
        });
      } catch (error) {
        emitError(socket, event, error);
      }
    }
  );

  socket.on(
    "fs:action:checksum",
    async (
      data: { path?: string; algo?: "md5" | "sha256" } & SudoPayload
    ) => {
      const event = "fs:action:checksum";
      try {
        const path = data?.path;
        const algo = data?.algo || "sha256";
        if (!path) {
          socket.emit(event, { success: false, error: "Path is required" });
          return;
        }
        const bin = algo === "md5" ? "md5sum" : "sha256sum";
        const result = await runCmd(
          client,
          `${bin} ${escapeShell(path)}`,
          data?.sudoPassword
        );
        if (result.needsSudo && !data?.sudoPassword) {
          socket.emit(event, {
            success: false,
            needsSudo: true,
            error: "Permission denied — sudo required",
          });
          return;
        }
        if (result.exitCode !== 0) {
          socket.emit(event, {
            success: false,
            error: result.stderr.trim() || "Checksum failed",
          });
          return;
        }
        const hash = result.stdout.trim().split(/\s+/)[0] || "";
        socket.emit(event, { success: true, data: { algo, hash, path } });
      } catch (error) {
        emitError(socket, event, error);
      }
    }
  );

  socket.on(
    "fs:action:search",
    async (
      data: {
        path?: string;
        query?: string;
        type?: "all" | "file" | "dir";
        limit?: number;
      } & SudoPayload
    ) => {
      const event = "fs:action:search";
      try {
        const root = data?.path || "/";
        const query = data?.query?.trim();
        const limit = Math.min(Math.max(data?.limit || 100, 10), 300);
        if (!query || query.length < 1) {
          socket.emit(event, { success: false, error: "Search query required" });
          return;
        }
        // Escape for find -name pattern
        const safeQuery = query.replace(/["\\]/g, "");
        const typeFlag =
          data?.type === "file" ? "-type f" : data?.type === "dir" ? "-type d" : "";
        const cmd = `timeout 20 find ${escapeShell(root)} -maxdepth 6 ${typeFlag} -iname ${escapeShell(`*${safeQuery}*`)} 2>/dev/null | head -n ${limit}`;
        const result = await runCmd(client, cmd, data?.sudoPassword);
        if (result.needsSudo && !data?.sudoPassword) {
          socket.emit(event, {
            success: false,
            needsSudo: true,
            error: "Permission denied — sudo required to search here",
          });
          return;
        }
        const results = result.stdout
          .trim()
          .split("\n")
          .filter(Boolean)
          .map((p) => ({
            path: p,
            name: p.split("/").filter(Boolean).pop() || p,
            isDir: false,
          }));
        socket.emit(event, {
          success: true,
          data: { root, query, results },
        });
      } catch (error) {
        emitError(socket, event, error);
      }
    }
  );

  socket.on("fs:action:home", async () => {
    const event = "fs:action:home";
    try {
      const result = await runCmd(
        client,
        `printf '%s\\n' "$HOME"; getent passwd "$(id -un)" 2>/dev/null | cut -d: -f6`
      );
      const lines = result.stdout
        .split("\n")
        .map((l) => l.trim())
        .filter(Boolean);
      const path =
        lines.find((l) => l.startsWith("/")) ||
        lines[0] ||
        "/";
      socket.emit(event, { success: true, data: { path } });
    } catch (error) {
      emitError(socket, event, error);
    }
  });

  socket.on("fs:action:devices", async () => {
    const event = "fs:action:devices";
    try {
      const result = await runCmd(
        client,
        `lsblk -J -b -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT,LABEL,UUID,RM,HOTPLUG,MODEL 2>/dev/null || echo '{"blockdevices":[]}'`
      );

      type LsblkNode = {
        name?: string;
        size?: string | number;
        type?: string;
        fstype?: string | null;
        mountpoint?: string | null;
        label?: string | null;
        uuid?: string | null;
        rm?: boolean | string | number;
        hotplug?: boolean | string | number;
        model?: string | null;
        children?: LsblkNode[];
      };

      type DeviceEntry = {
        name: string;
        device: string;
        size: number;
        type: string;
        fstype: string;
        label: string;
        mountpoint: string;
        removable: boolean;
      };

      const toBool = (v: boolean | string | number | undefined) =>
        v === true || v === "1" || v === 1;

      const flatten = (
        nodes: LsblkNode[],
        acc: DeviceEntry[] = []
      ): DeviceEntry[] => {
        for (const n of nodes || []) {
          const name = n.name || "";
          acc.push({
            name,
            device: name ? `/dev/${name}` : "",
            size:
              typeof n.size === "string"
                ? parseInt(n.size, 10) || 0
                : Number(n.size) || 0,
            type: n.type || "",
            fstype: n.fstype || "",
            label: n.label || "",
            mountpoint: n.mountpoint || "",
            removable: toBool(n.rm) || toBool(n.hotplug),
          });
          if (n.children?.length) flatten(n.children, acc);
        }
        return acc;
      };

      let devices: DeviceEntry[] = [];
      try {
        const parsed = JSON.parse(
          result.stdout.trim() || '{"blockdevices":[]}'
        );
        devices = flatten(parsed.blockdevices || []);
      } catch {
        devices = [];
      }

      const skipFs = new Set([
        "squashfs",
        "iso9660",
        "udf",
        "swap",
      ]);
      const usableType = new Set([
        "part",
        "lvm",
        "crypt",
        "disk",
        "raid1",
        "raid0",
        "raid5",
        "raid6",
        "raid10",
      ]);

      const mounted = devices
        .filter((d) => {
          if (!d.mountpoint) return false;
          if (!usableType.has(d.type)) return false;
          if (d.fstype && skipFs.has(d.fstype)) return false;
          if (d.mountpoint.startsWith("/snap/")) return false;
          if (d.name.startsWith("loop")) return false;
          return true;
        })
        .map((d) => ({
          name: d.label || d.name,
          device: d.device,
          path: d.mountpoint,
          fstype: d.fstype,
          size: d.size,
          label: d.label,
          removable: d.removable,
        }))
        .sort((a, b) => a.path.localeCompare(b.path))
        .filter(
          (d, i, arr) => arr.findIndex((x) => x.path === d.path) === i
        );

      const unmounted = devices
        .filter(
          (d) =>
            !d.mountpoint &&
            !!d.fstype &&
            !skipFs.has(d.fstype) &&
            usableType.has(d.type) &&
            !d.name.startsWith("loop") &&
            d.type !== "disk" // bare disks without partitions — skip; show parts
        )
        .map((d) => ({
          name: d.label || d.name,
          device: d.device,
          fstype: d.fstype,
          size: d.size,
          label: d.label,
          removable: d.removable,
        }));

      socket.emit(event, {
        success: true,
        data: { mounted, unmounted },
      });
    } catch (error) {
      emitError(socket, event, error);
    }
  });
}
