import { Socket } from "socket.io";
import { SSHClient } from "../ssh/client";
import { bashLogin, splitMarked } from "../utils/shell";

export interface DockerContainer {
  id: string;
  name: string;
  image: string;
  status: string;
  state: string;
  ports: string;
  created: string;
}

export interface DockerImage {
  id: string;
  repository: string;
  tag: string;
  size: string;
  created: string;
}

async function gatherDocker(client: SSHClient) {
  const batch = [
    `M='###LWGUI'`,
    `echo "\${M}:BIN###"`,
    `command -v docker || true`,
    `echo "\${M}:VER###"`,
    `docker version --format '{{.Server.Version}}' 2>/dev/null || docker --version 2>/dev/null || true`,
    `echo "\${M}:INFO###"`,
    `docker info --format '{{json .}}' 2>/dev/null | head -c 8000 || true`,
    `echo "\${M}:PS###"`,
    `docker ps -a --format '{{json .}}' 2>/dev/null | head -n 200 || true`,
    `echo "\${M}:IMAGES###"`,
    `docker images --format '{{json .}}' 2>/dev/null | head -n 100 || true`,
    `echo "\${M}:DF###"`,
    `docker system df 2>/dev/null || true`,
  ].join("; ");

  const { stdout } = await client.executeCommand(bashLogin(batch));
  const sec = splitMarked(stdout);

  const bin = (sec.BIN || "").trim();
  const installed = Boolean(bin);
  const version = (sec.VER || "").trim() || undefined;

  let daemonRunning = false;
  let containersRunning = 0;
  let containersPaused = 0;
  let containersStopped = 0;
  let imagesCount = 0;
  let serverErrors: string[] = [];

  try {
    const info = JSON.parse(sec.INFO || "{}") as Record<string, unknown>;
    if (info && Object.keys(info).length) {
      daemonRunning = true;
      containersRunning = Number(info.ContainersRunning || 0);
      containersPaused = Number(info.ContainersPaused || 0);
      containersStopped = Number(info.ContainersStopped || 0);
      imagesCount = Number(info.Images || 0);
      if (Array.isArray(info.ServerErrors)) {
        serverErrors = (info.ServerErrors as unknown[]).map(String);
      }
    }
  } catch {
    daemonRunning = installed && Boolean(version) && !/Cannot connect/i.test(sec.INFO || "");
  }

  const containers: DockerContainer[] = [];
  for (const line of (sec.PS || "").split("\n")) {
    const t = line.trim();
    if (!t.startsWith("{")) continue;
    try {
      const row = JSON.parse(t) as Record<string, string>;
      containers.push({
        id: (row.ID || row.Id || "").slice(0, 12),
        name: (row.Names || row.Name || "").replace(/^\//, ""),
        image: row.Image || "",
        status: row.Status || "",
        state: (row.State || "").toLowerCase() || inferState(row.Status || ""),
        ports: row.Ports || "",
        created: row.CreatedAt || row.RunningFor || "",
      });
    } catch {
      /* skip */
    }
  }

  const images: DockerImage[] = [];
  for (const line of (sec.IMAGES || "").split("\n")) {
    const t = line.trim();
    if (!t.startsWith("{")) continue;
    try {
      const row = JSON.parse(t) as Record<string, string>;
      images.push({
        id: (row.ID || "").slice(0, 12),
        repository: row.Repository || "<none>",
        tag: row.Tag || "<none>",
        size: row.Size || "",
        created: row.CreatedAt || row.CreatedSince || "",
      });
    } catch {
      /* skip */
    }
  }

  const insights: string[] = [];
  if (!installed) {
    insights.push("Docker CLI is not installed on this host.");
  } else if (!daemonRunning) {
    insights.push("Docker is installed but the daemon is not reachable.");
  } else {
    insights.push(
      `Daemon OK — ${containersRunning} running, ${containersStopped} stopped, ${imagesCount || images.length} image(s).`
    );
  }
  if (serverErrors.length) {
    insights.push(`Docker reported: ${serverErrors[0]}`);
  }
  insights.push("This page is view-only — container lifecycle actions are not available.");

  return {
    scannedAt: new Date().toISOString(),
    installed,
    version,
    daemonRunning,
    summary: {
      running: containersRunning || containers.filter((c) => c.state === "running").length,
      paused: containersPaused,
      stopped:
        containersStopped ||
        containers.filter((c) => c.state !== "running" && c.state !== "paused")
          .length,
      images: imagesCount || images.length,
    },
    containers,
    images,
    diskUsage: (sec.DF || "").trim(),
    insights,
  };
}

function inferState(status: string): string {
  const s = status.toLowerCase();
  if (s.startsWith("up")) return "running";
  if (s.includes("paused")) return "paused";
  if (s.includes("exited") || s.includes("created")) return "exited";
  return "unknown";
}

export function registerDockerActions(client: SSHClient, socket: Socket) {
  socket.on("ssh:action:docker", async () => {
    try {
      const data = await gatherDocker(client);
      socket.emit("ssh:action:docker", { success: true, data });
    } catch (error) {
      socket.emit("ssh:action:docker", {
        success: false,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  });
}
