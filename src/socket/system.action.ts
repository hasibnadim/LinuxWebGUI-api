import { Socket } from "socket.io";
import { SSHClient } from "../ssh/client";

export function registerSystemActions(client: SSHClient, socket: Socket) {
  socket.on("ssh:action:cpu", async () => {
    try {
      // Get CPU information
      const {
        stdout: cpuStdout,
        stderr: cpuStderr,
        exitCode: cpuExitCode,
      } = await client.executeCommand("lscpu");
      if (cpuExitCode !== 0) {
        socket.emit("ssh:action:cpu", {
          error: cpuStderr || "CPU command failed",
        });
        return;
      }

      // Get CPU frequency (current speed)
      const {
        stdout: freqStdout,
        stderr: freqStderr,
        exitCode: freqExitCode,
      } = await client.executeCommand(
        "cat /proc/cpuinfo | grep 'cpu MHz' | head -1 | awk '{print $4}'",
      );

      // Get CPU utilization
      const {
        stdout: utilStdout,
        stderr: utilStderr,
        exitCode: utilExitCode,
      } = await client.executeCommand(
        "top -bn1 | grep 'Cpu(s)' | awk '{print $2}' | sed 's/%us//'",
      );

      // Get system uptime
      const {
        stdout: uptimeStdout,
        stderr: uptimeStderr,
        exitCode: uptimeExitCode,
      } = await client.executeCommand("uptime -p");

      // Get total processes
      const {
        stdout: procStdout,
        stderr: procStderr,
        exitCode: procExitCode,
      } = await client.executeCommand("ps aux | wc -l");

      // Get load average
      const {
        stdout: loadStdout,
        stderr: loadStderr,
        exitCode: loadExitCode,
      } = await client.executeCommand("cat /proc/loadavg");

      const cpuLines = cpuStdout.split("\n");
      const cpuResult: Record<string, string> = {};

      cpuLines.forEach((line) => {
        const [key, value] = line.split(":");
        if (key && value) {
          cpuResult[key.trim()] = value.trim();
        }
      });

      // Add additional CPU metrics
      cpuResult["Base Speed (MHz)"] =
        freqExitCode === 0 ? freqStdout.trim() : "Unknown";
      cpuResult["CPU Utilization (%)"] =
        utilExitCode === 0 ? utilStdout.trim() : "Unknown";
      cpuResult["System Uptime"] =
        uptimeExitCode === 0 ? uptimeStdout.trim() : "Unknown";
      cpuResult["Total Processes"] =
        procExitCode === 0 ? procStdout.trim() : "Unknown";

      if (loadExitCode === 0) {
        const loadAvg = loadStdout.trim().split(" ");
        cpuResult["Load Average (1min)"] = loadAvg[0] || "Unknown";
        cpuResult["Load Average (5min)"] = loadAvg[1] || "Unknown";
        cpuResult["Load Average (15min)"] = loadAvg[2] || "Unknown";
      }

      socket.emit("ssh:action:cpu", cpuResult);
    } catch (error) {
      socket.emit("ssh:action:cpu", { error: `System error: ${error}` });
    }
  });

  socket.on("ssh:action:memory", async () => {
    try {
      // Get memory information
      const {
        stdout: memStdout,
        stderr: memStderr,
        exitCode: memExitCode,
      } = await client.executeCommand("free -h");
      if (memExitCode !== 0) {
        socket.emit("ssh:action:memory", {
          error: memStderr || "Memory command failed",
        });
        return;
      }

      // Get detailed memory info
      const {
        stdout: memInfoStdout,
        stderr: memInfoStderr,
        exitCode: memInfoExitCode,
      } = await client.executeCommand("cat /proc/meminfo");

      // Get swap information
      const {
        stdout: swapStdout,
        stderr: swapStderr,
        exitCode: swapExitCode,
      } = await client.executeCommand("swapon --show");

      const memResult: Record<string, string> = {};

      // Parse free -h output
      const memLines = memStdout.split("\n");
      memLines.forEach((line) => {
        const parts = line.trim().split(/\s+/);
        if (parts.length >= 3) {
          const type = parts[0];
          if (type !== "Mem" && type !== "Swap") return;

          memResult[`${type} Total`] = parts[1] || "Unknown";
          memResult[`${type} Used`] = parts[2] || "Unknown";
          memResult[`${type} Free`] = parts[3] || "Unknown";
          if (parts[4]) memResult[`${type} Shared`] = parts[4];
          if (parts[5]) memResult[`${type} Cache/Available`] = parts[5];
          if (parts[6]) memResult[`${type} Available`] = parts[6];
        }
      });

      // Parse /proc/meminfo for detailed info
      if (memInfoExitCode === 0) {
        const memInfoLines = memInfoStdout.split("\n");
        memInfoLines.forEach((line) => {
          const [key, value, unit] = line.trim().split(/\s+/);
          if (key && value) {
            const cleanKey = key.replace(":", "");
            let cleanValue = unit ? `${value} ${unit}` : value;

            // Convert to human-readable format for display
            if (unit === "kB") {
              const kbValue = parseFloat(value);
              if (kbValue >= 1024 * 1024) {
                cleanValue = `${(kbValue / (1024 * 1024)).toFixed(1)} GiB`;
              } else if (kbValue >= 1024) {
                cleanValue = `${(kbValue / 1024).toFixed(1)} MiB`;
              } else {
                cleanValue = `${kbValue.toFixed(0)} KiB`;
              }
            }

            memResult[cleanKey] = cleanValue;
          }
        });
      }

      // Calculate memory usage percentage1
      const memTotal = parseFloat(
        memResult["MemTotal"]?.replace(/[^0-9.]/g, "") || "0",
      );
      const memAvailable = parseFloat(
        memResult["MemAvailable"]?.replace(/[^0-9.]/g, "") || "0",
      );
      if (memTotal > 0) {
        const usedPercentage = (
          ((memTotal - memAvailable) / memTotal) *
          100
        ).toFixed(1);
        memResult["Memory Usage (%)"] = usedPercentage;

        // Add used memory in human-readable format
        const usedMemory = memTotal - memAvailable;
        if (usedMemory >= 1024 * 1024) {
          memResult["Used Memory"] =
            `${(usedMemory / (1024 * 1024)).toFixed(1)} GiB`;
        } else if (usedMemory >= 1024) {
          memResult["Used Memory"] = `${(usedMemory / 1024).toFixed(1)} MiB`;
        } else {
          memResult["Used Memory"] = `${usedMemory.toFixed(0)} KiB`;
        }
      }

      // Add swap usage percentage if swap exists
      if (swapExitCode === 0 && swapStdout.trim()) {
        const swapLines = swapStdout.split("\n");
        if (swapLines.length > 1 && swapLines[1]) {
          const swapParts = swapLines[1].trim().split(/\s+/);
          if (swapParts.length >= 3) {
            const swapTotal = parseFloat(
              swapParts[2]?.replace(/[^0-9.]/g, "") || "0",
            );
            const swapUsed = parseFloat(
              swapParts[3]?.replace(/[^0-9.]/g, "") || "0",
            );
            if (swapTotal > 0) {
              const swapUsagePercentage = (
                (swapUsed / swapTotal) *
                100
              ).toFixed(1);
              memResult["Swap Usage (%)"] = swapUsagePercentage;
            }
          }
        }
      }

      socket.emit("ssh:action:memory", memResult);
    } catch (error) {
      socket.emit("ssh:action:memory", { error: `Memory error: ${error}` });
    }
  });

  socket.on("ssh:action:disk", async () => {
    try {
      const diskResult: Record<string, string> = {};

      // Get disk usage information using df command
      const {
        stdout: dfStdout,
        stderr: dfStderr,
        exitCode: dfExitCode,
      } = await client.executeCommand("df -h");
      if (dfExitCode !== 0) {
        socket.emit("ssh:action:disk", {
          error: dfStderr || "Disk command failed",
        });
        return;
      }

      // Parse df output
      const dfLines = dfStdout.split("\n");
      const diskInfo: Array<{
        filesystem: string;
        size: string;
        used: string;
        available: string;
        usage: string;
        mount: string;
      }> = [];

      dfLines.forEach((line, index) => {
        if (index === 0 || !line.trim()) return; // Skip header and empty lines

        const parts = line.trim().split(/\s+/);
        if (parts.length >= 6) {
          diskInfo.push({
            filesystem: parts[0] || "",
            size: parts[1] || "",
            used: parts[2] || "",
            available: parts[3] || "",
            usage: parts[4] || "",
            mount: parts[5] || "",
          });
        }
      });

      diskResult["diskInfo"] = JSON.stringify(diskInfo);

      // Get disk I/O statistics using iostat
      try {
        const { stdout: iostatStdout, exitCode: iostatExitCode } =
          await client.executeCommand("iostat -x 1 1");
        if (iostatExitCode === 0) {
          const iostatLines = iostatStdout.split("\n");
          let deviceSection = false;
          const ioStats: Array<{
            device: string;
            tps: string;
            readKBs: string;
            writeKBs: string;
            awaitTime: string;
            util: string;
          }> = [];

          iostatLines.forEach((line) => {
            if (line.includes("Device")) {
              deviceSection = true;
              return;
            }

            if (deviceSection && line.trim()) {
              const parts = line.trim().split(/\s+/);
              if (parts.length >= 6) {
                ioStats.push({
                  device: parts[0] || "",
                  tps: parts[1] || "",
                  readKBs: parts[2] || "",
                  writeKBs: parts[3] || "",
                  awaitTime: parts[4] || "",
                  util: parts[5] || "",
                });
              }
            }
          });

          diskResult["ioStats"] = JSON.stringify(ioStats);
        }
      } catch (iostatError) {
        // iostat might not be available, continue without it
        console.log("iostat not available:", iostatError);
      }

      // Get filesystem types using lsblk
      try {
        const { stdout: lsblkStdout, exitCode: lsblkExitCode } =
          await client.executeCommand("lsblk -f");
        if (lsblkExitCode === 0) {
          diskResult["filesystemInfo"] = lsblkStdout;
        }
      } catch (lsblkError) {
        console.log("lsblk not available:", lsblkError);
      }

      socket.emit("ssh:action:disk", diskResult);
    } catch (error) {
      socket.emit("ssh:action:disk", { error: `Disk error: ${error}` });
    }
  });
}
