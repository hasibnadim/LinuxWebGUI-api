import { Socket } from "socket.io";
import { SSHClient } from "../ssh/client";
import { shellQuote } from "../utils/shell";

type CpuStatSample = { idle: number; total: number };

function parseLscpu(stdout: string): Record<string, string> {
  const map: Record<string, string> = {};
  for (const line of stdout.split("\n")) {
    const idx = line.indexOf(":");
    if (idx === -1) continue;
    const key = line.slice(0, idx).trim();
    const value = line.slice(idx + 1).trim();
    if (key) map[key] = value;
  }
  return map;
}

function parseProcStat(line: string): CpuStatSample | null {
  const parts = line.trim().split(/\s+/);
  if (parts[0] !== "cpu" || parts.length < 5) return null;
  const nums = parts.slice(1).map((n) => parseInt(n, 10) || 0);
  const idle = (nums[3] || 0) + (nums[4] || 0);
  const total = nums.reduce((a, b) => a + b, 0);
  return { idle, total };
}

function calcUtil(prev: CpuStatSample | null, curr: CpuStatSample | null) {
  if (!prev || !curr || curr.total <= prev.total) {
    return { total: 0, user: 0, system: 0, idle: 100, iowait: 0 };
  }
  const dTotal = curr.total - prev.total;
  const dIdle = curr.idle - prev.idle;
  const busy = Math.max(0, dTotal - dIdle);
  const pct = (n: number) => Math.round((n / dTotal) * 1000) / 10;
  return {
    total: pct(busy),
    idle: pct(dIdle),
    user: 0,
    system: 0,
    iowait: 0,
  };
}

function kbToBytes(kb: number) {
  return kb * 1024;
}

function parseMeminfo(stdout: string): Record<string, number> {
  const map: Record<string, number> = {};
  for (const line of stdout.split("\n")) {
    const m = line.match(/^(\w+):\s+(\d+)/);
    if (m?.[1] && m[2]) map[m[1]] = parseInt(m[2], 10);
  }
  return map;
}

function parseSizeToBytes(size: string): number {
  const m = size.trim().match(/^([\d.]+)([KMGTP]?)$/i);
  if (!m?.[1]) return 0;
  const n = parseFloat(m[1]);
  const u = (m[2] || "").toUpperCase();
  const mult: Record<string, number> = {
    "": 1,
    K: 1024,
    M: 1024 ** 2,
    G: 1024 ** 3,
    T: 1024 ** 4,
    P: 1024 ** 5,
  };
  return Math.round(n * (mult[u] || 1));
}

export function registerSystemActions(client: SSHClient, socket: Socket) {
  let prevCpuStat: CpuStatSample | null = null;
  type DiskStatRow = {
    name: string;
    readSectors: number;
    writeSectors: number;
    readOps: number;
    writeOps: number;
    ioTicksMs: number;
    weightedIoMs?: number;
  };
  let prevDiskStats: Map<string, DiskStatRow> | null = null;
  let prevDiskStatsAt = 0;

  async function sampleCpuLive() {
    const script = `
echo '===STAT==='; head -1 /proc/stat
echo '===LOAD==='; cat /proc/loadavg
echo '===UPTIME==='; cat /proc/uptime
echo '===FREQ==='; (cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq 2>/dev/null || awk '/cpu MHz/{print $4; exit}' /proc/cpuinfo)
echo '===PROCS==='; ps -e --no-headers | wc -l
echo '===TOP==='; ps -eo pid,user,%cpu,%mem,comm --sort=-%cpu --no-headers | head -10
`.trim();

    const { stdout, exitCode, stderr } = await client.executeCommand(
      `bash -c ${shellQuote(script)}`
    );
    if (exitCode !== 0) {
      throw new Error(stderr.trim() || "Failed to sample CPU");
    }

    const sections: Record<string, string> = {};
    let current = "";
    for (const line of stdout.split("\n")) {
      if (line.startsWith("===") && line.endsWith("===")) {
        current = line.replace(/=/g, "");
        sections[current] = "";
      } else if (current) {
        sections[current] = (sections[current] || "") + line + "\n";
      }
    }

    const currStat = parseProcStat((sections.STAT || "").trim());
    let utilization = calcUtil(prevCpuStat, currStat);
    if (currStat) prevCpuStat = currStat;

    // First sample has no delta — take a quick second sample for accuracy
    if (utilization.total === 0 && currStat) {
      await new Promise((r) => setTimeout(r, 120));
      const { stdout: s2 } = await client.executeCommand("head -1 /proc/stat");
      const next = parseProcStat(s2.trim());
      utilization = calcUtil(currStat, next);
      if (next) prevCpuStat = next;
    }

    const loadParts = (sections.LOAD || "").trim().split(/\s+/);
    const uptimeParts = (sections.UPTIME || "").trim().split(/\s+/);
    const uptimeSeconds = parseFloat(uptimeParts[0] || "0");

    let frequencyMHz = 0;
    const freqRaw = (sections.FREQ || "").trim();
    if (freqRaw) {
      const n = parseFloat(freqRaw);
      // scaling_cur_freq is in kHz
      frequencyMHz = n > 10000 ? Math.round(n / 1000) : Math.round(n);
    }

    const topProcesses = (sections.TOP || "")
      .trim()
      .split("\n")
      .filter(Boolean)
      .map((line) => {
        const parts = line.trim().split(/\s+/);
        return {
          pid: parts[0] || "",
          user: parts[1] || "",
          cpu: parseFloat(parts[2] || "0"),
          mem: parseFloat(parts[3] || "0"),
          command: parts.slice(4).join(" ") || "",
        };
      });

    const days = Math.floor(uptimeSeconds / 86400);
    const hours = Math.floor((uptimeSeconds % 86400) / 3600);
    const mins = Math.floor((uptimeSeconds % 3600) / 60);
    const uptime =
      days > 0
        ? `${days}d ${hours}h ${mins}m`
        : hours > 0
          ? `${hours}h ${mins}m`
          : `${mins}m`;

    return {
      utilization,
      frequencyMHz,
      loadAverage: {
        one: parseFloat(loadParts[0] || "0"),
        five: parseFloat(loadParts[1] || "0"),
        fifteen: parseFloat(loadParts[2] || "0"),
      },
      uptime,
      uptimeSeconds,
      processCount: parseInt((sections.PROCS || "").trim(), 10) || 0,
      topProcesses,
    };
  }

  socket.on("ssh:action:cpu:live", async () => {
    try {
      const data = await sampleCpuLive();
      socket.emit("ssh:action:cpu:live", { success: true, data });
    } catch (error) {
      socket.emit("ssh:action:cpu:live", {
        success: false,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  });

  socket.on("ssh:action:cpu", async () => {
    try {
      const { stdout, exitCode, stderr } = await client.executeCommand("lscpu");
      if (exitCode !== 0) {
        socket.emit("ssh:action:cpu", {
          success: false,
          error: stderr.trim() || "lscpu failed",
        });
        return;
      }

      const info = parseLscpu(stdout);
      const live = await sampleCpuLive();

      const vulnerabilities: Record<string, string> = {};
      for (const [k, v] of Object.entries(info)) {
        if (k.startsWith("Vulnerability ")) {
          vulnerabilities[k.replace("Vulnerability ", "")] = v;
        }
      }

      const flags = (info.Flags || info.flags || "")
        .split(/\s+/)
        .filter(Boolean)
        .slice(0, 80);

      socket.emit("ssh:action:cpu", {
        success: true,
        data: {
          model: info["Model name"] || info["Model"] || "Unknown",
          vendor: info["Vendor ID"] || info["CPU implementer"] || "Unknown",
          architecture: info.Architecture || "Unknown",
          cores:
            parseInt(info["Core(s) per socket"] || "0", 10) *
              parseInt(info["Socket(s)"] || "1", 10) ||
            parseInt(info["CPU(s)"] || "0", 10),
          threads: parseInt(info["CPU(s)"] || "0", 10),
          sockets: parseInt(info["Socket(s)"] || "1", 10),
          threadsPerCore: parseInt(info["Thread(s) per core"] || "1", 10),
          family: info["CPU family"] || info["CPU architecture"] || "",
          stepping: info.Stepping || "",
          maxMHz: parseFloat(info["CPU max MHz"] || "0") || undefined,
          minMHz: parseFloat(info["CPU min MHz"] || "0") || undefined,
          bogomips: info.BogoMIPS || info.BogoMips || "",
          byteOrder: info["Byte Order"] || "",
          opModes: info["CPU op-mode(s)"] || "",
          virtualization: info.Virtualization || info["Hypervisor vendor"] || "",
          addressSizes: info["Address sizes"] || "",
          caches: {
            l1d: info["L1d cache"] || "",
            l1i: info["L1i cache"] || "",
            l2: info["L2 cache"] || "",
            l3: info["L3 cache"] || "",
          },
          numa: {
            nodes: info["NUMA node(s)"] || "1",
            node0Cpus: info["NUMA node0 CPU(s)"] || info["On-line CPU(s) list"] || "",
          },
          onlineCpus: info["On-line CPU(s) list"] || "",
          flags,
          vulnerabilities,
          live,
        },
      });
    } catch (error) {
      socket.emit("ssh:action:cpu", {
        success: false,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  });

  async function sampleMemory() {
    const script = `
echo '===MEMINFO==='; cat /proc/meminfo
echo '===SWAP==='; swapon --show --bytes --noheadings 2>/dev/null || true
echo '===TOP==='; ps -eo pid,user,%mem,%cpu,comm --sort=-%mem --no-headers | head -10
`.trim();

    const { stdout, exitCode, stderr } = await client.executeCommand(
      `bash -c ${shellQuote(script)}`
    );
    if (exitCode !== 0) {
      throw new Error(stderr.trim() || "Failed to read memory");
    }

    const sections: Record<string, string> = {};
    let current = "";
    for (const line of stdout.split("\n")) {
      if (line.startsWith("===") && line.endsWith("===")) {
        current = line.replace(/=/g, "");
        sections[current] = "";
      } else if (current) {
        sections[current] = (sections[current] || "") + line + "\n";
      }
    }

    const mem = parseMeminfo(sections.MEMINFO || "");
    const total = kbToBytes(mem.MemTotal || 0);
    const available = kbToBytes(mem.MemAvailable || mem.MemFree || 0);
    const free = kbToBytes(mem.MemFree || 0);
    const cached = kbToBytes((mem.Cached || 0) + (mem.Buffers || 0));
    const used = Math.max(0, total - available);
    const usagePercent =
      total > 0 ? Math.round((used / total) * 1000) / 10 : 0;

    const swapTotal = kbToBytes(mem.SwapTotal || 0);
    const swapFree = kbToBytes(mem.SwapFree || 0);
    const swapUsed = Math.max(0, swapTotal - swapFree);
    const swapPercent =
      swapTotal > 0 ? Math.round((swapUsed / swapTotal) * 1000) / 10 : 0;

    const swapDevices = (sections.SWAP || "")
      .trim()
      .split("\n")
      .filter(Boolean)
      .map((line) => {
        const p = line.trim().split(/\s+/);
        return {
          device: p[0] || "",
          type: p[1] || "",
          size: parseInt(p[2] || "0", 10),
          used: parseInt(p[3] || "0", 10),
        };
      });

    const topProcesses = (sections.TOP || "")
      .trim()
      .split("\n")
      .filter(Boolean)
      .map((line) => {
        const parts = line.trim().split(/\s+/);
        return {
          pid: parts[0] || "",
          user: parts[1] || "",
          mem: parseFloat(parts[2] || "0"),
          cpu: parseFloat(parts[3] || "0"),
          command: parts.slice(4).join(" ") || "",
        };
      });

    return {
      ram: {
        total,
        used,
        free,
        available,
        cached,
        buffers: kbToBytes(mem.Buffers || 0),
        shared: kbToBytes(mem.Shmem || 0),
        usagePercent,
      },
      swap: {
        total: swapTotal,
        used: swapUsed,
        free: swapFree,
        usagePercent: swapPercent,
        devices: swapDevices,
      },
      details: {
        dirty: kbToBytes(mem.Dirty || 0),
        writeback: kbToBytes(mem.Writeback || 0),
        mapped: kbToBytes(mem.Mapped || 0),
        slab: kbToBytes(mem.Slab || 0),
        commitLimit: kbToBytes(mem.CommitLimit || 0),
        committedAS: kbToBytes(mem.Committed_AS || 0),
      },
      topProcesses,
    };
  }

  socket.on("ssh:action:memory", async () => {
    try {
      const data = await sampleMemory();
      socket.emit("ssh:action:memory", { success: true, data });
    } catch (error) {
      socket.emit("ssh:action:memory", {
        success: false,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  });

  socket.on("ssh:action:memory:live", async () => {
    try {
      const data = await sampleMemory();
      socket.emit("ssh:action:memory:live", {
        success: true,
        data: {
          ram: data.ram,
          swap: data.swap,
          topProcesses: data.topProcesses,
        },
      });
    } catch (error) {
      socket.emit("ssh:action:memory:live", {
        success: false,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  });

  socket.on("ssh:action:disk", async () => {
    try {
      const script = `
echo '===DF==='; df -PB1 -x tmpfs -x devtmpfs -x squashfs --output=source,fstype,size,used,avail,pcent,target 2>/dev/null || df -PB1
echo '===LSBLK==='; lsblk -J -b -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT,MODEL,ROTA,RM 2>/dev/null || echo '{"blockdevices":[]}'
echo '===INODE==='; df -Pi -x tmpfs -x devtmpfs 2>/dev/null | tail -n +2 || true
echo '===DISKSTATS==='; cat /proc/diskstats 2>/dev/null || true
echo '===SMARTBIN==='; command -v smartctl >/dev/null && echo yes || echo no
`.trim();

      const { stdout, exitCode, stderr } = await client.executeCommand(
        `bash -c ${shellQuote(script)}`
      );
      if (exitCode !== 0) {
        socket.emit("ssh:action:disk", {
          success: false,
          error: stderr.trim() || "Failed to read disk info",
        });
        return;
      }

      const sections: Record<string, string> = {};
      let current = "";
      for (const line of stdout.split("\n")) {
        if (line.startsWith("===") && line.endsWith("===")) {
          current = line.replace(/=/g, "");
          sections[current] = "";
        } else if (current) {
          sections[current] = (sections[current] || "") + line + "\n";
        }
      }

      const filesystems = (sections.DF || "")
        .trim()
        .split("\n")
        .filter((l) => l && !l.startsWith("Filesystem") && !l.startsWith("Source"))
        .map((line) => {
          const p = line.trim().split(/\s+/);
          if (p.length >= 6 && /^\d+$/.test(p[2] || "")) {
            const target = p.slice(6).join(" ") || p[5] || "";
            return {
              filesystem: p[0] || "",
              fstype: p[1] || "",
              size: parseInt(p[2] || "0", 10),
              used: parseInt(p[3] || "0", 10),
              available: parseInt(p[4] || "0", 10),
              usagePercent: parseFloat((p[5] || "0").replace("%", "")),
              mount: target.startsWith("/") ? target : p.slice(5).join(" "),
            };
          }
          return {
            filesystem: p[0] || "",
            fstype: "",
            size: parseInt(p[1] || "0", 10),
            used: parseInt(p[2] || "0", 10),
            available: parseInt(p[3] || "0", 10),
            usagePercent: parseFloat((p[4] || "0").replace("%", "")),
            mount: p.slice(5).join(" ") || "",
          };
        })
        .filter((f) => f.filesystem && f.mount);

      type BlockDevice = {
        name: string;
        size: number;
        type: string;
        fstype: string;
        mount: string;
        model: string;
        rotational: boolean;
        removable: boolean;
      };

      type LsblkNode = {
        name?: string;
        size?: string | number;
        type?: string;
        fstype?: string | null;
        mountpoint?: string | null;
        model?: string | null;
        rota?: boolean | string | number;
        rm?: boolean | string | number;
        children?: LsblkNode[];
      };

      const flattenLsblk = (
        nodes: LsblkNode[],
        acc: BlockDevice[] = []
      ): BlockDevice[] => {
        for (const n of nodes || []) {
          acc.push({
            name: n.name || "",
            size:
              typeof n.size === "string"
                ? parseInt(n.size, 10)
                : Number(n.size) || 0,
            type: n.type || "",
            fstype: n.fstype || "",
            mount: n.mountpoint || "",
            model: n.model || "",
            rotational: n.rota === true || n.rota === "1" || n.rota === 1,
            removable: n.rm === true || n.rm === "1" || n.rm === 1,
          });
          if (n.children?.length) flattenLsblk(n.children, acc);
        }
        return acc;
      };

      let blockDevices: BlockDevice[] = [];
      try {
        const parsed = JSON.parse(
          (sections.LSBLK || "").trim() || '{"blockdevices":[]}'
        );
        blockDevices = flattenLsblk(parsed.blockdevices || []);
      } catch {
        blockDevices = [];
      }

      const inodes = (sections.INODE || "")
        .trim()
        .split("\n")
        .filter(Boolean)
        .map((line) => {
          const p = line.trim().split(/\s+/);
          return {
            filesystem: p[0] || "",
            inodes: parseInt(p[1] || "0", 10),
            used: parseInt(p[2] || "0", 10),
            free: parseInt(p[3] || "0", 10),
            usagePercent: parseFloat((p[4] || "0").replace("%", "")),
            mount: p.slice(5).join(" ") || "",
          };
        });

      const inodeHotspots = [...inodes]
        .filter((i) => i.inodes > 0 && !i.mount.startsWith("/snap"))
        .sort((a, b) => b.usagePercent - a.usagePercent)
        .slice(0, 10);

      // I/O rates from /proc/diskstats deltas
      type StatRow = {
        name: string;
        readSectors: number;
        writeSectors: number;
        readOps: number;
        writeOps: number;
        ioTicksMs: number;
        weightedIoMs: number;
      };
      const parseDiskstats = (raw: string): Map<string, StatRow> => {
        const map = new Map<string, StatRow>();
        for (const line of raw.trim().split("\n").filter(Boolean)) {
          const p = line.trim().split(/\s+/);
          if (p.length < 14) continue;
          const name = p[2] || "";
          // skip partitions like sda1 for rates; keep whole disks + nvme namespaces without pN
          if (!name || /\d+$/.test(name.replace(/^nvme\d+n\d+/, ""))) {
            // keep nvme0n1, skip nvme0n1p1; skip sda1
            if (/^(sd|vd|xvd|hd)[a-z]+\d+$/.test(name)) continue;
            if (/^nvme\d+n\d+p\d+$/.test(name)) continue;
            if (/^mmcblk\d+p\d+$/.test(name)) continue;
          }
          map.set(name, {
            name,
            readOps: parseInt(p[3] || "0", 10),
            readSectors: parseInt(p[5] || "0", 10),
            writeOps: parseInt(p[7] || "0", 10),
            writeSectors: parseInt(p[9] || "0", 10),
            ioTicksMs: parseInt(p[12] || "0", 10),
            weightedIoMs: parseInt(p[13] || "0", 10),
          });
        }
        return map;
      };

      const now = Date.now();
      let currStats = parseDiskstats(sections.DISKSTATS || "");
      // first call: brief second sample for meaningful rates
      if (!prevDiskStats || now - prevDiskStatsAt < 200) {
        await new Promise((r) => setTimeout(r, 200));
        const { stdout: s2 } = await client.executeCommand(
          "cat /proc/diskstats 2>/dev/null || true"
        );
        prevDiskStats = currStats;
        prevDiskStatsAt = now;
        currStats = parseDiskstats(s2);
      }

      const dtSec = Math.max((Date.now() - prevDiskStatsAt) / 1000, 0.15);
      const ioRates = Array.from(currStats.values())
        .map((curr) => {
          const prev = prevDiskStats?.get(curr.name);
          if (!prev) {
            return {
              device: curr.name,
              readBytesPerSec: 0,
              writeBytesPerSec: 0,
              readOpsPerSec: 0,
              writeOpsPerSec: 0,
              utilPercent: 0,
            };
          }
          const readBytesPerSec =
            ((curr.readSectors - prev.readSectors) * 512) / dtSec;
          const writeBytesPerSec =
            ((curr.writeSectors - prev.writeSectors) * 512) / dtSec;
          const readOpsPerSec = (curr.readOps - prev.readOps) / dtSec;
          const writeOpsPerSec = (curr.writeOps - prev.writeOps) / dtSec;
          const utilPercent = Math.min(
            100,
            Math.max(0, ((curr.ioTicksMs - prev.ioTicksMs) / (dtSec * 1000)) * 100)
          );
          return {
            device: curr.name,
            readBytesPerSec: Math.max(0, Math.round(readBytesPerSec)),
            writeBytesPerSec: Math.max(0, Math.round(writeBytesPerSec)),
            readOpsPerSec: Math.max(0, Math.round(readOpsPerSec * 10) / 10),
            writeOpsPerSec: Math.max(0, Math.round(writeOpsPerSec * 10) / 10),
            utilPercent: Math.round(utilPercent * 10) / 10,
          };
        })
        .filter((r) => r.device)
        .sort(
          (a, b) =>
            b.readBytesPerSec +
            b.writeBytesPerSec -
            (a.readBytesPerSec + a.writeBytesPerSec)
        );

      prevDiskStats = currStats;
      prevDiskStatsAt = Date.now();

      // SMART health (optional — requires smartctl)
      const smartAvailable = (sections.SMARTBIN || "").trim() === "yes";
      type SmartDevice = {
        device: string;
        model: string;
        health: string;
        passed: boolean | null;
        temperature?: number;
        powerOnHours?: number;
        reallocatedSectors?: number;
        available: boolean;
        message?: string;
      };
      const smart: SmartDevice[] = [];

      if (smartAvailable) {
        const diskNames = blockDevices.filter((d) => d.type === "disk");
        const targets: string[] =
          diskNames.length > 0
            ? diskNames.map((d) => `/dev/${d.name}`)
            : [];

        if (targets.length === 0) {
          const { stdout: scanOut } = await client.executeCommand(
            "smartctl --scan 2>/dev/null | awk '{print $1}' | head -8"
          );
          targets.push(
            ...scanOut
              .trim()
              .split("\n")
              .map((s) => s.trim())
              .filter(Boolean)
          );
        }

        for (const device of targets.slice(0, 8)) {
          try {
            const { stdout: text } = await client.executeCommand(
              `smartctl -H -A -i ${shellQuote(device)} 2>/dev/null | head -160`
            );
            const healthMatch = text.match(
              /SMART overall-health self-assessment test result:\s*(.+)/i
            );
            const passed =
              /PASSED/i.test(healthMatch?.[1] || "")
                ? true
                : /FAILED/i.test(healthMatch?.[1] || "")
                  ? false
                  : null;
            const model =
              text.match(/Device Model:\s*(.+)/i)?.[1]?.trim() ||
              text.match(/Model Number:\s*(.+)/i)?.[1]?.trim() ||
              text.match(/Product:\s*(.+)/i)?.[1]?.trim() ||
              "";
            const temp =
              parseInt(
                text.match(
                  /(?:Temperature_Celsius|Airflow_Temperature_Cel).*?\s(\d+)\s/i
                )?.[1] ||
                  text.match(/Current Temperature:\s*(\d+)/i)?.[1] ||
                  "0",
                10
              ) || undefined;
            const powerOn =
              parseInt(
                text.match(/Power_On_Hours.*?(\d+)\s*$/im)?.[1] ||
                  text.match(/Power On Hours:\s*(\d+)/i)?.[1] ||
                  "0",
                10
              ) || undefined;
            const realloc =
              parseInt(
                text.match(/Reallocated_Sector_Ct.*?(\d+)\s*$/im)?.[1] || "0",
                10
              ) || undefined;

            if (!text.trim()) {
              smart.push({
                device,
                model: "",
                health: "Unavailable",
                passed: null,
                available: false,
                message: "No SMART data (needs root / smartmontools)",
              });
              continue;
            }

            const entry: SmartDevice = {
              device,
              model,
              health: healthMatch?.[1]?.trim() || "Unknown",
              passed,
              available: true,
            };
            if (typeof temp === "number") entry.temperature = temp;
            if (typeof powerOn === "number") entry.powerOnHours = powerOn;
            if (typeof realloc === "number") entry.reallocatedSectors = realloc;
            smart.push(entry);
          } catch {
            smart.push({
              device,
              model: "",
              health: "Unavailable",
              passed: null,
              available: false,
              message: "smartctl could not read this device",
            });
          }
        }
      }

      const disks = blockDevices.filter((d) => d.type === "disk");
      const totalCapacity = disks.reduce((s, d) => s + d.size, 0);
      const root = filesystems.find((f) => f.mount === "/") || filesystems[0];
      const totalUsed = filesystems
        .filter((f) => f.mount === "/" || !f.mount.startsWith("/snap"))
        .reduce((s, f) => s + f.used, 0);

      socket.emit("ssh:action:disk", {
        success: true,
        data: {
          summary: {
            diskCount: disks.length,
            totalCapacity,
            rootUsagePercent: root?.usagePercent || 0,
            rootUsed: root?.used || 0,
            rootSize: root?.size || 0,
            mountCount: filesystems.length,
            totalUsedApprox: totalUsed,
            smartAvailable,
          },
          filesystems,
          blockDevices,
          inodes,
          inodeHotspots,
          ioRates,
          smart,
        },
      });
    } catch (error) {
      socket.emit("ssh:action:disk", {
        success: false,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  });

  socket.on("ssh:action:disk:io", async () => {
    try {
      const { stdout, exitCode, stderr } = await client.executeCommand(
        "cat /proc/diskstats 2>/dev/null"
      );
      if (exitCode !== 0) {
        socket.emit("ssh:action:disk:io", {
          success: false,
          error: stderr.trim() || "Failed to read diskstats",
        });
        return;
      }

      type StatRow = {
        name: string;
        readSectors: number;
        writeSectors: number;
        readOps: number;
        writeOps: number;
        ioTicksMs: number;
      };
      const parse = (raw: string) => {
        const map = new Map<string, StatRow>();
        for (const line of raw.trim().split("\n").filter(Boolean)) {
          const p = line.trim().split(/\s+/);
          if (p.length < 14) continue;
          const name = p[2] || "";
          if (/^(sd|vd|xvd|hd)[a-z]+\d+$/.test(name)) continue;
          if (/^nvme\d+n\d+p\d+$/.test(name)) continue;
          if (/^mmcblk\d+p\d+$/.test(name)) continue;
          map.set(name, {
            name,
            readOps: parseInt(p[3] || "0", 10),
            readSectors: parseInt(p[5] || "0", 10),
            writeOps: parseInt(p[7] || "0", 10),
            writeSectors: parseInt(p[9] || "0", 10),
            ioTicksMs: parseInt(p[12] || "0", 10),
          });
        }
        return map;
      };

      const curr = parse(stdout);
      const now = Date.now();
      if (!prevDiskStats || now - prevDiskStatsAt < 150) {
        await new Promise((r) => setTimeout(r, 200));
        const { stdout: s2 } = await client.executeCommand(
          "cat /proc/diskstats 2>/dev/null"
        );
        prevDiskStats = curr;
        prevDiskStatsAt = now;
        const next = parse(s2);
        const dt = Math.max((Date.now() - prevDiskStatsAt) / 1000, 0.15);
        const ioRates = Array.from(next.values()).map((c) => {
          const p = prevDiskStats?.get(c.name);
          if (!p) {
            return {
              device: c.name,
              readBytesPerSec: 0,
              writeBytesPerSec: 0,
              readOpsPerSec: 0,
              writeOpsPerSec: 0,
              utilPercent: 0,
            };
          }
          return {
            device: c.name,
            readBytesPerSec: Math.max(
              0,
              Math.round(((c.readSectors - p.readSectors) * 512) / dt)
            ),
            writeBytesPerSec: Math.max(
              0,
              Math.round(((c.writeSectors - p.writeSectors) * 512) / dt)
            ),
            readOpsPerSec: Math.max(
              0,
              Math.round(((c.readOps - p.readOps) / dt) * 10) / 10
            ),
            writeOpsPerSec: Math.max(
              0,
              Math.round(((c.writeOps - p.writeOps) / dt) * 10) / 10
            ),
            utilPercent: Math.round(
              Math.min(100, Math.max(0, ((c.ioTicksMs - p.ioTicksMs) / (dt * 1000)) * 100)) *
                10
            ) / 10,
          };
        });
        prevDiskStats = next;
        prevDiskStatsAt = Date.now();
        socket.emit("ssh:action:disk:io", { success: true, data: { ioRates } });
        return;
      }

      const dt = Math.max((now - prevDiskStatsAt) / 1000, 0.15);
      const ioRates = Array.from(curr.values()).map((c) => {
        const p = prevDiskStats?.get(c.name);
        if (!p) {
          return {
            device: c.name,
            readBytesPerSec: 0,
            writeBytesPerSec: 0,
            readOpsPerSec: 0,
            writeOpsPerSec: 0,
            utilPercent: 0,
          };
        }
        return {
          device: c.name,
          readBytesPerSec: Math.max(
            0,
            Math.round(((c.readSectors - p.readSectors) * 512) / dt)
          ),
          writeBytesPerSec: Math.max(
            0,
            Math.round(((c.writeSectors - p.writeSectors) * 512) / dt)
          ),
          readOpsPerSec: Math.max(
            0,
            Math.round(((c.readOps - p.readOps) / dt) * 10) / 10
          ),
          writeOpsPerSec: Math.max(
            0,
            Math.round(((c.writeOps - p.writeOps) / dt) * 10) / 10
          ),
          utilPercent:
            Math.round(
              Math.min(
                100,
                Math.max(0, ((c.ioTicksMs - p.ioTicksMs) / (dt * 1000)) * 100)
              ) * 10
            ) / 10,
        };
      });
      prevDiskStats = curr;
      prevDiskStatsAt = now;
      socket.emit("ssh:action:disk:io", { success: true, data: { ioRates } });
    } catch (error) {
      socket.emit("ssh:action:disk:io", {
        success: false,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  });

  socket.on(
    "ssh:action:disk:largest",
    async (data: { path?: string; limit?: number }) => {
      try {
        const targetPath = data?.path || "/";
        const limit = Math.min(Math.max(data?.limit || 15, 5), 40);

        // depth-1 only, stay on one filesystem, timeout to avoid hanging the panel
        const cmd = `timeout 25 du -x -d 1 -B1 ${shellQuote(targetPath)} 2>/dev/null | sort -nr | head -n ${limit + 1}`;
        const { stdout, exitCode, stderr } = await client.executeCommand(cmd);

        const parseDu = (raw: string) =>
          raw
            .trim()
            .split("\n")
            .filter(Boolean)
            .map((line) => {
              const m = line.trim().match(/^(\d+)\s+(.*)$/);
              if (!m?.[1] || !m[2]) return null;
              return { size: parseInt(m[1], 10), path: m[2] };
            })
            .filter((e): e is { size: number; path: string } => Boolean(e))
            .filter((e) => e.path !== targetPath.replace(/\/$/, "") && e.path !== targetPath)
            .slice(0, limit);

        if (exitCode !== 0 && !stdout.trim()) {
          const { stdout: out2, exitCode: code2 } = await client.executeCommand(
            `du -x -d 1 ${shellQuote(targetPath)} 2>/dev/null | sort -nr | head -n ${limit + 1}`
          );
          if (code2 !== 0 && !out2.trim()) {
            socket.emit("ssh:action:disk:largest", {
              success: false,
              error:
                stderr.trim() ||
                "Failed to scan directories (permission or timeout)",
            });
            return;
          }
          // without -B1, sizes are in 1024-byte blocks
          const entries = parseDu(out2).map((e) => ({
            ...e,
            size: e.size * 1024,
          }));
          socket.emit("ssh:action:disk:largest", {
            success: true,
            data: { path: targetPath, entries },
          });
          return;
        }

        socket.emit("ssh:action:disk:largest", {
          success: true,
          data: { path: targetPath, entries: parseDu(stdout) },
        });
      } catch (error) {
        socket.emit("ssh:action:disk:largest", {
          success: false,
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }
  );
}

// keep helper exported for potential tests
export const __systemHelpers = { parseSizeToBytes, parseLscpu, parseMeminfo };
