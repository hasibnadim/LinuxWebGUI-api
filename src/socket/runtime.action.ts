import { Socket } from "socket.io";
import { SSHClient } from "../ssh/client";
import { bashLogin, splitMarked } from "../utils/shell";

export interface RuntimeProbe {
  id: string;
  label: string;
  installed: boolean;
  version?: string;
  path?: string;
  details?: string;
}

export interface RuntimeProcess {
  pid: string;
  user: string;
  cpu: number;
  mem: number;
  command: string;
  runtime: string;
}

export interface Pm2Process {
  name: string;
  pmId: number;
  status: string;
  cpu: number;
  mem: number;
  restarts: number;
  uptime?: string;
  pid?: number;
}

async function gatherRuntime(client: SSHClient) {
  const batch = [
    `M='###LWGUI'`,
    `echo "\${M}:NODE###"`,
    `(command -v node; node -v 2>/dev/null) || true`,
    `echo "\${M}:NPM###"`,
    `(command -v npm; npm -v 2>/dev/null) || true`,
    `echo "\${M}:PM2###"`,
    `(command -v pm2; pm2 -v 2>/dev/null) || true`,
    `echo "\${M}:PM2LIST###"`,
    `pm2 jlist 2>/dev/null || echo '[]'`,
    `echo "\${M}:DOTNET###"`,
    `(command -v dotnet; dotnet --version 2>/dev/null) || true`,
    `echo "\${M}:PHP###"`,
    `(command -v php; php -v 2>/dev/null | head -1) || true`,
    `echo "\${M}:PHPFPM###"`,
    `(systemctl is-active php*-fpm 2>/dev/null | head -1; command -v php-fpm || command -v php-fpm8.3 || command -v php-fpm8.2 || true)`,
    `echo "\${M}:GO###"`,
    `(command -v go; go version 2>/dev/null) || true`,
    `echo "\${M}:PYTHON###"`,
    `(command -v python3 || command -v python; (python3 -V || python -V) 2>/dev/null) || true`,
    `echo "\${M}:JAVA###"`,
    `(command -v java; java -version 2>&1 | head -1) || true`,
    `echo "\${M}:RUBY###"`,
    `(command -v ruby; ruby -v 2>/dev/null) || true`,
    `echo "\${M}:RUST###"`,
    `(command -v rustc; rustc --version 2>/dev/null) || true`,
    `echo "\${M}:DENO###"`,
    `(command -v deno; deno --version 2>/dev/null | head -1) || true`,
    `echo "\${M}:BUN###"`,
    `(command -v bun; bun --version 2>/dev/null) || true`,
    `echo "\${M}:PERL###"`,
    `(command -v perl; perl -v 2>/dev/null | sed -n '2p') || true`,
    `echo "\${M}:PS###"`,
    `ps -eo pid,user,%cpu,%mem,cmd --sort=-%cpu 2>/dev/null | head -n 250 || true`,
  ].join("; ");

  const { stdout } = await client.executeCommand(bashLogin(batch));
  const sec = splitMarked(stdout);

  const probe = (
    id: string,
    label: string,
    raw: string,
    versionRe?: RegExp
  ): RuntimeProbe => {
    const lines = raw
      .split("\n")
      .map((l) => l.trim())
      .filter(Boolean);
    const path = lines.find((l) => l.startsWith("/")) || "";
    const versionLine =
      lines.find((l) => versionRe?.test(l) || /v?\d+\.\d+/.test(l)) ||
      lines[1] ||
      lines[0] ||
      "";
    const installed = Boolean(path) || /v?\d+\.\d+/.test(versionLine);
    const p: RuntimeProbe = { id, label, installed };
    if (path) p.path = path;
    if (versionLine && versionLine !== path) p.version = versionLine.slice(0, 120);
    return p;
  };

  const runtimes: RuntimeProbe[] = [
    probe("node", "Node.js", sec.NODE || ""),
    probe("npm", "npm", sec.NPM || ""),
    probe("pm2", "PM2", sec.PM2 || ""),
    probe("dotnet", ".NET", sec.DOTNET || ""),
    probe("php", "PHP", sec.PHP || ""),
    probe("go", "Go", sec.GO || "", /go version/i),
    probe("python", "Python", sec.PYTHON || "", /Python/i),
    probe("java", "Java", sec.JAVA || "", /version|openjdk|java/i),
    probe("ruby", "Ruby", sec.RUBY || "", /ruby/i),
    probe("rust", "Rust", sec.RUST || "", /rustc/i),
    probe("deno", "Deno", sec.DENO || ""),
    probe("bun", "Bun", sec.BUN || ""),
    probe("perl", "Perl", sec.PERL || "", /v\d/i),
  ];

  const phpFpm = (sec.PHPFPM || "").trim();
  if (phpFpm) {
    const fpm: RuntimeProbe = {
      id: "php-fpm",
      label: "PHP-FPM",
      installed: true,
      details: phpFpm.split("\n").filter(Boolean).join(" · ").slice(0, 160),
    };
    runtimes.push(fpm);
  }

  // PM2 processes
  let pm2Processes: Pm2Process[] = [];
  try {
    const list = JSON.parse(sec.PM2LIST || "[]") as Array<Record<string, unknown>>;
    if (Array.isArray(list)) {
      pm2Processes = list.map((p) => {
        const env = (p.pm2_env || {}) as Record<string, unknown>;
        const monit = (p.monit || {}) as Record<string, unknown>;
        const item: Pm2Process = {
          name: String(p.name || env.name || "app"),
          pmId: Number(p.pm_id ?? env.pm_id ?? -1),
          status: String(env.status || "unknown"),
          cpu: Number(monit.cpu || 0),
          mem: Number(monit.memory || 0),
          restarts: Number(env.restart_time || 0),
        };
        if (p.pid != null) item.pid = Number(p.pid);
        return item;
      });
    }
  } catch {
    pm2Processes = [];
  }

  const detectRuntime = (cmd: string): string | null => {
    if (/\bpm2\b/i.test(cmd)) return "pm2";
    if (/\bnode\b|\bnpm\b|\bnpx\b|\byarn\b|\bpnpm\b/i.test(cmd)) return "node";
    if (/\bdotnet\b/i.test(cmd)) return "dotnet";
    if (/\bphp(-fpm)?\d*\b/i.test(cmd)) return "php";
    if (/(^|[\/\s])go(lang)?(\s|$)/i.test(cmd) && !/google/i.test(cmd))
      return "go";
    if (/\bpython\d*\b/i.test(cmd)) return "python";
    if (/\bjava\b|\bjar\b/i.test(cmd)) return "java";
    if (/\bruby\b|\brails\b|\bpuma\b|\bunicorn\b/i.test(cmd)) return "ruby";
    if (/\bdeno\b/i.test(cmd)) return "deno";
    if (/\bbun\b/i.test(cmd)) return "bun";
    if (/\bperl\b/i.test(cmd)) return "perl";
    return null;
  };

  const processes: RuntimeProcess[] = [];
  const psLines = (sec.PS || "").split("\n").slice(1);
  for (const line of psLines) {
    const m = line.trim().match(
      /^(\d+)\s+(\S+)\s+([\d.]+)\s+([\d.]+)\s+(.+)$/
    );
    if (!m) continue;
    const runtime = detectRuntime(m[5] || "");
    if (!runtime) continue;
    // skip the scanner itself
    if (/ps -eo|LWGUI/i.test(m[5] || "")) continue;
    processes.push({
      pid: m[1]!,
      user: m[2]!,
      cpu: parseFloat(m[3] || "0"),
      mem: parseFloat(m[4] || "0"),
      command: (m[5] || "").slice(0, 200),
      runtime,
    });
  }

  const installedCount = runtimes.filter((r) => r.installed).length;
  const insights: string[] = [];
  if (installedCount === 0) {
    insights.push("No common application runtimes detected on PATH.");
  } else {
    insights.push(
      `${installedCount} runtime tool(s) found: ${runtimes
        .filter((r) => r.installed)
        .map((r) => r.label)
        .join(", ")}.`
    );
  }
  if (pm2Processes.length) {
    const online = pm2Processes.filter((p) => p.status === "online").length;
    insights.push(
      `PM2 managing ${pm2Processes.length} process(es) (${online} online).`
    );
  }
  if (processes.length) {
    insights.push(
      `${processes.length} matching runtime process(es) in the top CPU list.`
    );
  }

  return {
    scannedAt: new Date().toISOString(),
    runtimes,
    processes: processes.slice(0, 80),
    pm2: {
      installed: runtimes.some((r) => r.id === "pm2" && r.installed),
      processes: pm2Processes,
    },
    summary: {
      installedCount,
      processCount: processes.length,
      pm2Count: pm2Processes.length,
    },
    insights,
  };
}

export function registerRuntimeActions(client: SSHClient, socket: Socket) {
  socket.on("ssh:action:runtime", async () => {
    try {
      const data = await gatherRuntime(client);
      socket.emit("ssh:action:runtime", { success: true, data });
    } catch (error) {
      socket.emit("ssh:action:runtime", {
        success: false,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  });
}
