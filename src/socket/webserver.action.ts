import { Socket } from "socket.io";
import { SSHClient } from "../ssh/client";
import { shellQuote, splitMarked } from "../utils/shell";
import { runElevated, type SudoPayload } from "../utils/sudo";

export interface SiteRule {
  engine: "nginx" | "apache";
  fileName: string;
  fullPath: string;
  isEnabled: boolean;
  serverNames: string[];
  listenPorts: string[];
  rootPath?: string;
  sslEnabled: boolean;
  phpEnabled: boolean;
  proxyEnabled: boolean;
  sslCertificate?: string;
  sslCertificateKey?: string;
  accessLog?: string;
  errorLog?: string;
  proxyPass?: string;
  fastcgiPass?: string;
  locationCount: number;
  rewriteRules: number;
  serverBlocks: number;
}

export interface EngineInfo {
  engine: "nginx" | "apache";
  installed: boolean;
  binary?: string;
  version?: string;
  status?: string;
  enabled?: string;
  configPath?: string;
  processCount?: number;
  listeningPorts?: string[];
  sitesAvailablePath?: string;
  sitesEnabledPath?: string;
}

function parseNginxConfig(content: string) {
  const result = {
    serverNames: [] as string[],
    listenPorts: [] as string[],
    sslEnabled: false,
    phpEnabled: false,
    proxyEnabled: false,
    serverBlocks: 0,
    locationCount: 0,
    rewriteRules: 0,
    rootPath: undefined as string | undefined,
    sslCertificate: undefined as string | undefined,
    sslCertificateKey: undefined as string | undefined,
    accessLog: undefined as string | undefined,
    errorLog: undefined as string | undefined,
    proxyPass: undefined as string | undefined,
    fastcgiPass: undefined as string | undefined,
  };

  let inServer = false;
  let locationDepth = 0;

  for (const raw of content.split("\n")) {
    const line = raw.trim().replace(/#.*$/, "").trim();
    if (!line) continue;
    if (/^server\b/.test(line)) {
      inServer = true;
      result.serverBlocks++;
      continue;
    }
    if (/^location\b/.test(line)) {
      result.locationCount++;
      locationDepth++;
      continue;
    }
    if (line === "}") {
      if (locationDepth > 0) locationDepth--;
      else inServer = false;
      continue;
    }
    if (!inServer) continue;

    if (line.startsWith("server_name")) {
      result.serverNames.push(
        ...line
          .replace(/^server_name/, "")
          .replace(/;/g, "")
          .trim()
          .split(/\s+/)
          .filter(Boolean)
      );
    } else if (line.startsWith("listen")) {
      result.listenPorts.push(
        line.replace(/^listen/, "").replace(/;/g, "").trim()
      );
    } else if (line.startsWith("root")) {
      result.rootPath = line.replace(/^root/, "").replace(/;/g, "").trim();
    } else if (line.startsWith("ssl_certificate_key")) {
      result.sslCertificateKey = line
        .replace(/^ssl_certificate_key/, "")
        .replace(/;/g, "")
        .trim();
      result.sslEnabled = true;
    } else if (line.startsWith("ssl_certificate")) {
      result.sslCertificate = line
        .replace(/^ssl_certificate/, "")
        .replace(/;/g, "")
        .trim();
      result.sslEnabled = true;
    } else if (line.startsWith("access_log")) {
      result.accessLog = line.replace(/^access_log/, "").replace(/;/g, "").trim();
    } else if (line.startsWith("error_log")) {
      result.errorLog = line.replace(/^error_log/, "").replace(/;/g, "").trim();
    } else if (line.startsWith("fastcgi_pass")) {
      result.fastcgiPass = line
        .replace(/^fastcgi_pass/, "")
        .replace(/;/g, "")
        .trim();
      result.phpEnabled = true;
    } else if (line.startsWith("proxy_pass")) {
      result.proxyPass = line.replace(/^proxy_pass/, "").replace(/;/g, "").trim();
      result.proxyEnabled = true;
    } else if (line.startsWith("rewrite")) {
      result.rewriteRules++;
    }
    if (/\bssl\b|\b443\b/.test(line)) result.sslEnabled = true;
    if (/\.php|fastcgi/.test(line)) result.phpEnabled = true;
  }

  return result;
}

function parseApacheConfig(content: string) {
  const result = {
    serverNames: [] as string[],
    listenPorts: [] as string[],
    sslEnabled: false,
    phpEnabled: false,
    proxyEnabled: false,
    serverBlocks: 0,
    locationCount: 0,
    rewriteRules: 0,
    rootPath: undefined as string | undefined,
    sslCertificate: undefined as string | undefined,
    sslCertificateKey: undefined as string | undefined,
    accessLog: undefined as string | undefined,
    errorLog: undefined as string | undefined,
    proxyPass: undefined as string | undefined,
    fastcgiPass: undefined as string | undefined,
  };

  for (const raw of content.split("\n")) {
    const line = raw.trim().replace(/#.*$/, "").trim();
    if (!line) continue;

    const vh = line.match(/<VirtualHost\s+([^>]+)>/i);
    if (vh?.[1]) {
      result.serverBlocks++;
      result.listenPorts.push(vh[1].trim());
      continue;
    }
    if (/^ServerName\s+/i.test(line)) {
      result.serverNames.push(line.replace(/^ServerName\s+/i, "").trim());
    } else if (/^ServerAlias\s+/i.test(line)) {
      result.serverNames.push(
        ...line
          .replace(/^ServerAlias\s+/i, "")
          .trim()
          .split(/\s+/)
          .filter(Boolean)
      );
    } else if (/^DocumentRoot\s+/i.test(line)) {
      result.rootPath = line
        .replace(/^DocumentRoot\s+/i, "")
        .replace(/"/g, "")
        .trim();
    } else if (/^SSLCertificateFile\s+/i.test(line)) {
      result.sslCertificate = line
        .replace(/^SSLCertificateFile\s+/i, "")
        .replace(/"/g, "")
        .trim();
      result.sslEnabled = true;
    } else if (/^SSLCertificateKeyFile\s+/i.test(line)) {
      result.sslCertificateKey = line
        .replace(/^SSLCertificateKeyFile\s+/i, "")
        .replace(/"/g, "")
        .trim();
      result.sslEnabled = true;
    } else if (/^CustomLog\s+/i.test(line) || /^TransferLog\s+/i.test(line)) {
      result.accessLog = line.split(/\s+/)[1];
    } else if (/^ErrorLog\s+/i.test(line)) {
      result.errorLog = line.split(/\s+/)[1];
    } else if (/^ProxyPass\s+/i.test(line)) {
      result.proxyPass = line.replace(/^ProxyPass\s+/i, "").trim();
      result.proxyEnabled = true;
    } else if (/^RewriteRule\s+/i.test(line)) {
      result.rewriteRules++;
    } else if (/^<(Directory|Location|Files)\b/i.test(line)) {
      result.locationCount++;
    }
    if (/SSLEngine\s+on/i.test(line) || /\b443\b/.test(line)) {
      result.sslEnabled = true;
    }
    if (/\.php|php-fpm|mod_php/i.test(line)) result.phpEnabled = true;
  }

  return result;
}

function siteFromParsed(
  engine: "nginx" | "apache",
  fileName: string,
  fullPath: string,
  isEnabled: boolean,
  content: string
): SiteRule {
  const parsed =
    engine === "nginx" ? parseNginxConfig(content) : parseApacheConfig(content);
  const site: SiteRule = {
    engine,
    fileName,
    fullPath,
    isEnabled,
    serverNames: [...new Set(parsed.serverNames)],
    listenPorts: [...new Set(parsed.listenPorts)],
    sslEnabled: parsed.sslEnabled,
    phpEnabled: parsed.phpEnabled,
    proxyEnabled: parsed.proxyEnabled,
    locationCount: parsed.locationCount,
    rewriteRules: parsed.rewriteRules,
    serverBlocks: parsed.serverBlocks,
  };
  if (parsed.rootPath) site.rootPath = parsed.rootPath;
  if (parsed.sslCertificate) site.sslCertificate = parsed.sslCertificate;
  if (parsed.sslCertificateKey) site.sslCertificateKey = parsed.sslCertificateKey;
  if (parsed.accessLog) site.accessLog = parsed.accessLog;
  if (parsed.errorLog) site.errorLog = parsed.errorLog;
  if (parsed.proxyPass) site.proxyPass = parsed.proxyPass;
  if (parsed.fastcgiPass) site.fastcgiPass = parsed.fastcgiPass;
  return site;
}

function buildInsights(
  nginx: EngineInfo,
  apache: EngineInfo,
  rules: SiteRule[]
) {
  const insights: string[] = [];
  if (!nginx.installed && !apache.installed) {
    insights.push("Neither Nginx nor Apache is installed on this host.");
  }
  if (nginx.installed && nginx.status !== "active") {
    insights.push(
      `Nginx is installed but not active (${nginx.status || "unknown"}).`
    );
  }
  if (apache.installed && apache.status !== "active") {
    insights.push(
      `Apache is installed but not active (${apache.status || "unknown"}).`
    );
  }
  const disabled = rules.filter((r) => !r.isEnabled);
  if (disabled.length) {
    insights.push(`${disabled.length} site rule(s) available but not enabled.`);
  }
  const ssl = rules.filter((r) => r.sslEnabled).length;
  if (ssl) insights.push(`${ssl} site(s) have SSL configured.`);
  const proxy = rules.filter((r) => r.proxyEnabled).length;
  if (proxy) insights.push(`${proxy} site(s) use reverse proxy.`);
  return insights;
}

async function gatherWebServers(client: SSHClient) {
  const batch = [
    `M='###LWGUI'`,
    `echo "\${M}:NGINX_BIN###"`,
    `command -v nginx || true`,
    `echo "\${M}:NGINX_VER###"`,
    `nginx -v 2>&1 || true`,
    `echo "\${M}:NGINX_ACTIVE###"`,
    `systemctl is-active nginx 2>/dev/null || true`,
    `echo "\${M}:NGINX_ENABLED###"`,
    `systemctl is-enabled nginx 2>/dev/null || true`,
    `echo "\${M}:NGINX_CONF###"`,
    `nginx -V 2>&1 | tr ' ' '\\n' | grep conf-path= | head -1 || true`,
    `echo "\${M}:NGINX_PORTS###"`,
    `ss -tlnp 2>/dev/null | grep -i nginx || netstat -tlnp 2>/dev/null | grep -i nginx || true`,
    `echo "\${M}:NGINX_PS###"`,
    `ps -C nginx --no-headers 2>/dev/null | wc -l || true`,
    `echo "\${M}:NGINX_AVAIL###"`,
    `ls -1 /etc/nginx/sites-available 2>/dev/null || true`,
    `echo "\${M}:NGINX_EN###"`,
    `ls -1 /etc/nginx/sites-enabled 2>/dev/null || true`,
    `echo "\${M}:APACHE_BIN###"`,
    `(command -v apache2 || command -v httpd || true)`,
    `echo "\${M}:APACHE_VER###"`,
    `(apache2 -v 2>/dev/null || httpd -v 2>/dev/null || apachectl -v 2>/dev/null || true) | head -1`,
    `echo "\${M}:APACHE_ACTIVE###"`,
    `(systemctl is-active apache2 2>/dev/null || systemctl is-active httpd 2>/dev/null || true)`,
    `echo "\${M}:APACHE_ENABLED###"`,
    `(systemctl is-enabled apache2 2>/dev/null || systemctl is-enabled httpd 2>/dev/null || true)`,
    `echo "\${M}:APACHE_PORTS###"`,
    `ss -tlnp 2>/dev/null | grep -iE 'apache2|httpd' || netstat -tlnp 2>/dev/null | grep -iE 'apache2|httpd' || true`,
    `echo "\${M}:APACHE_PS###"`,
    `(ps -C apache2 --no-headers 2>/dev/null; ps -C httpd --no-headers 2>/dev/null) | wc -l`,
    `echo "\${M}:APACHE_AVAIL###"`,
    `ls -1 /etc/apache2/sites-available 2>/dev/null || ls -1 /etc/httpd/conf.d 2>/dev/null || true`,
    `echo "\${M}:APACHE_EN###"`,
    `ls -1 /etc/apache2/sites-enabled 2>/dev/null || ls -1 /etc/httpd/conf.d 2>/dev/null || true`,
    `echo "\${M}:APACHE_FLAVOR###"`,
    `if test -d /etc/apache2/sites-available; then echo debian; elif test -d /etc/httpd/conf.d; then echo rhel; else echo unknown; fi`,
  ].join("; ");

  const { stdout } = await client.executeCommand(`bash -lc ${shellQuote(batch)}`);
  const sec = splitMarked(stdout);

  const nginxBin = (sec.NGINX_BIN || "").trim();
  const apacheBin = (sec.APACHE_BIN || "").trim();
  const apacheFlavor = (sec.APACHE_FLAVOR || "unknown").trim();

  const nginx: EngineInfo = {
    engine: "nginx",
    installed: Boolean(nginxBin),
  };
  if (nginxBin) nginx.binary = nginxBin;
  const nVer = (sec.NGINX_VER || "").replace(/^nginx version:\s*/i, "").trim();
  if (nVer) nginx.version = nVer;
  const nStatus = (sec.NGINX_ACTIVE || "").trim();
  if (nStatus) nginx.status = nStatus;
  const nEn = (sec.NGINX_ENABLED || "").trim();
  if (nEn) nginx.enabled = nEn;
  nginx.configPath =
    (sec.NGINX_CONF || "").replace(/.*conf-path=/, "").trim() ||
    "/etc/nginx/nginx.conf";
  nginx.processCount = parseInt((sec.NGINX_PS || "0").trim(), 10) || 0;
  nginx.listeningPorts = (sec.NGINX_PORTS || "")
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean)
    .slice(0, 20);
  nginx.sitesAvailablePath = "/etc/nginx/sites-available";
  nginx.sitesEnabledPath = "/etc/nginx/sites-enabled";

  const apacheUnit = apacheBin.includes("httpd") ? "httpd" : "apache2";
  const apache: EngineInfo = {
    engine: "apache",
    installed: Boolean(apacheBin),
  };
  if (apacheBin) apache.binary = apacheBin;
  const aVer = (sec.APACHE_VER || "").trim();
  if (aVer) apache.version = aVer;
  const aStatus = (sec.APACHE_ACTIVE || "").trim();
  if (aStatus) apache.status = aStatus;
  const aEn = (sec.APACHE_ENABLED || "").trim();
  if (aEn) apache.enabled = aEn;
  apache.configPath =
    apacheFlavor === "rhel"
      ? "/etc/httpd/conf/httpd.conf"
      : "/etc/apache2/apache2.conf";
  apache.processCount = parseInt((sec.APACHE_PS || "0").trim(), 10) || 0;
  apache.listeningPorts = (sec.APACHE_PORTS || "")
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean)
    .slice(0, 20);
  apache.sitesAvailablePath =
    apacheFlavor === "rhel"
      ? "/etc/httpd/conf.d"
      : "/etc/apache2/sites-available";
  apache.sitesEnabledPath =
    apacheFlavor === "rhel"
      ? "/etc/httpd/conf.d"
      : "/etc/apache2/sites-enabled";

  const rules: SiteRule[] = [];

  async function loadSites(
    engine: "nginx" | "apache",
    availRaw: string,
    enabledRaw: string,
    availDir: string
  ) {
    const available = availRaw
      .split("\n")
      .map((s) => s.trim())
      .filter((s) => s && !s.endsWith(".bak") && s !== "README");
    const enabledSet = new Set(
      enabledRaw
        .split("\n")
        .map((s) => s.trim().replace(/\.conf$/, ""))
        .filter(Boolean)
    );

    const files = available.slice(0, 40);
    if (files.length === 0) return;

    const readCmd = files
      .map(
        (f) =>
          `echo "###FILE:${f.replace(/"/g, "")}###"; cat ${shellQuote(
            `${availDir}/${f}`
          )} 2>/dev/null || true`
      )
      .join("; ");
    const { stdout: configs } = await client.executeCommand(
      `bash -lc ${shellQuote(readCmd)}`
    );
    const chunks = configs.split(/###FILE:([^#]+)###\n?/);
    for (let i = 1; i < chunks.length; i += 2) {
      const fileName = (chunks[i] || "").trim();
      const content = chunks[i + 1] || "";
      if (!fileName) continue;
      const base = fileName.replace(/\.conf$/, "");
      const isEnabled =
        engine === "apache" && apacheFlavor === "rhel"
          ? true
          : enabledSet.has(fileName) ||
            enabledSet.has(base) ||
            enabledSet.has(`${base}.conf`);
      rules.push(
        siteFromParsed(engine, fileName, `${availDir}/${fileName}`, isEnabled, content)
      );
    }
  }

  if (nginx.installed) {
    await loadSites(
      "nginx",
      sec.NGINX_AVAIL || "",
      sec.NGINX_EN || "",
      "/etc/nginx/sites-available"
    );
  }
  if (apache.installed) {
    await loadSites(
      "apache",
      sec.APACHE_AVAIL || "",
      sec.APACHE_EN || "",
      apache.sitesAvailablePath!
    );
  }

  return {
    scannedAt: new Date().toISOString(),
    nginx,
    apache,
    apacheFlavor,
    apacheUnit,
    rules,
    insights: buildInsights(nginx, apache, rules),
  };
}

export function registerWebserverActions(client: SSHClient, socket: Socket) {
  const emitOverview = async () => {
    try {
      const data = await gatherWebServers(client);
      socket.emit("ssh:action:webservers", { success: true, data });
      socket.emit("ssh:action:nginx", {
        installed: data.nginx.installed,
        version: data.nginx.version,
        status: data.nginx.status,
        enabled: data.nginx.enabled,
        configPath: data.nginx.configPath,
        processCount: data.nginx.processCount,
        listeningPorts: data.nginx.listeningPorts,
        availableSites: data.rules.filter((r) => r.engine === "nginx"),
        enabledSites: data.rules.filter(
          (r) => r.engine === "nginx" && r.isEnabled
        ),
        sitesAvailableExists: data.nginx.installed,
        sitesEnabledExists: data.nginx.installed,
      });
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      socket.emit("ssh:action:webservers", { success: false, error: msg });
      socket.emit("ssh:action:nginx", { installed: false, error: msg });
    }
  };

  socket.on("ssh:action:webservers", () => {
    void emitOverview();
  });
  socket.on("ssh:action:nginx", () => {
    void emitOverview();
  });

  socket.on(
    "ssh:action:webservers:service",
    async (
      data: SudoPayload & {
        engine: "nginx" | "apache";
        action: "start" | "stop" | "restart" | "reload" | "configtest";
        unit?: string;
      }
    ) => {
      const event = "ssh:action:webservers:service";
      try {
        const engine = data?.engine;
        const action = data?.action;
        if (!engine || !action) {
          socket.emit(event, {
            success: false,
            error: "engine and action required",
          });
          return;
        }

        let cmd = "";
        if (engine === "nginx") {
          cmd = action === "configtest" ? "nginx -t" : `systemctl ${action} nginx`;
        } else {
          const unit = data.unit || "apache2";
          if (action === "configtest") {
            cmd =
              unit === "httpd"
                ? "httpd -t"
                : "apache2ctl configtest || apachectl configtest";
          } else {
            cmd = `systemctl ${action} ${unit}`;
          }
        }

        const result = await runElevated(client, cmd, data.sudoPassword);
        if (result.needsSudo && !data.sudoPassword) {
          socket.emit(event, {
            success: false,
            needsSudo: true,
            error: "Permission denied — sudo required",
          });
          return;
        }
        const payload: Record<string, unknown> = {
          success: result.exitCode === 0,
          needsSudo: result.needsSudo,
          data: { output: `${result.stdout}\n${result.stderr}`.trim() },
        };
        if (result.exitCode !== 0) {
          payload.error =
            result.stderr.trim() || result.stdout.trim() || "Command failed";
        }
        socket.emit(event, payload);
      } catch (error) {
        socket.emit(event, {
          success: false,
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }
  );

  for (const action of [
    "start",
    "stop",
    "restart",
    "reload",
    "configtest",
  ] as const) {
    socket.on(`ssh:action:nginx:${action}`, async (data?: SudoPayload) => {
      const result = await runElevated(
        client,
        action === "configtest" ? "nginx -t" : `systemctl ${action} nginx`,
        data?.sudoPassword
      );
      const payload: Record<string, unknown> = {
        success: result.exitCode === 0,
        needsSudo: result.needsSudo,
        output: `${result.stdout}\n${result.stderr}`.trim(),
      };
      if (result.exitCode !== 0) {
        payload.error = result.stderr.trim() || "Command failed";
      }
      socket.emit(`ssh:action:nginx:${action}`, payload);
    });
  }

  socket.on(
    "ssh:action:webservers:toggle",
    async (
      data: SudoPayload & {
        engine: "nginx" | "apache";
        fileName: string;
        enable: boolean;
        flavor?: string;
        unit?: string;
      }
    ) => {
      const event = "ssh:action:webservers:toggle";
      try {
        const fileName = (data?.fileName || "").trim();
        if (!fileName || /[/\\]/.test(fileName)) {
          socket.emit(event, { success: false, error: "Invalid site name" });
          return;
        }

        let cmd = "";
        if (data.engine === "nginx") {
          const avail = `/etc/nginx/sites-available/${fileName}`;
          const en = `/etc/nginx/sites-enabled/${fileName}`;
          cmd = data.enable
            ? `test -f ${shellQuote(avail)} && ln -sfn ${shellQuote(avail)} ${shellQuote(en)} && nginx -t`
            : `rm -f ${shellQuote(en)} && nginx -t`;
        } else if (data.flavor === "rhel") {
          socket.emit(event, {
            success: false,
            error:
              "RHEL httpd conf.d sites are always loaded — enable/disable is not automated here",
          });
          return;
        } else {
          const base = fileName.replace(/\.conf$/, "");
          cmd = data.enable
            ? `a2ensite ${shellQuote(base)} && apache2ctl configtest`
            : `a2dissite ${shellQuote(base)} && apache2ctl configtest`;
        }

        const result = await runElevated(client, cmd, data.sudoPassword);
        if (result.needsSudo && !data.sudoPassword) {
          socket.emit(event, {
            success: false,
            needsSudo: true,
            error: "Permission denied — sudo required to change site rules",
          });
          return;
        }

        if (result.exitCode === 0) {
          const unit =
            data.engine === "nginx" ? "nginx" : data.unit || "apache2";
          await runElevated(client, `systemctl reload ${unit}`, data.sudoPassword);
        }

        const payload: Record<string, unknown> = {
          success: result.exitCode === 0,
          needsSudo: result.needsSudo,
          data: { output: `${result.stdout}\n${result.stderr}`.trim() },
        };
        if (result.exitCode !== 0) {
          payload.error =
            result.stderr.trim() ||
            result.stdout.trim() ||
            "Failed to update site rule";
        }
        socket.emit(event, payload);
      } catch (error) {
        socket.emit(event, {
          success: false,
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }
  );

  socket.on(
    "ssh:action:webservers:getconfig",
    async (data: { filePath?: string }) => {
      const event = "ssh:action:webservers:getconfig";
      try {
        const filePath = data?.filePath || "";
        if (!filePath.startsWith("/etc/")) {
          socket.emit(event, { success: false, error: "Invalid config path" });
          return;
        }
        const { stdout, exitCode, stderr } = await client.executeCommand(
          `cat ${shellQuote(filePath)}`
        );
        const payload: Record<string, unknown> = {
          success: exitCode === 0,
          data: { content: stdout, filePath },
        };
        if (exitCode !== 0) payload.error = stderr || "Failed to read config";
        socket.emit(event, payload);
      } catch (error) {
        socket.emit(event, {
          success: false,
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }
  );

  socket.on("ssh:action:nginx:getconfig", async (data: { filePath?: string }) => {
    const filePath = data?.filePath || "";
    const { stdout, exitCode, stderr } = await client.executeCommand(
      `cat ${shellQuote(filePath)}`
    );
    const payload: Record<string, unknown> = {
      success: exitCode === 0,
      content: stdout,
      filePath,
    };
    if (exitCode !== 0) payload.error = stderr;
    socket.emit("ssh:action:nginx:getconfig", payload);
  });
}
