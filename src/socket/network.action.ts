import { Socket } from "socket.io";
import { SSHClient } from "../ssh/client";
import { shellQuote, splitMarked } from "../utils/shell";
import {
  errorMessage,
  isPermissionError,
  runElevated,
  type SudoPayload,
} from "../utils/sudo";

interface PortInfo {
  protocol: string;
  port: string;
  listenAddresses: string[]; // all addresses this port listens on (IPv4 + IPv6 merged)
  foreignAddress: string;
  state?: string;
  processId?: string;
  command?: string;
  uptime?: string;
  serviceType?: string;
  /** local = loopback only, private = LAN/bind IP, public = 0.0.0.0 / :: / * */
  exposure?: "local" | "private" | "public";
  /** Risk when publicly reachable */
  risk?: "low" | "medium" | "high";
  riskReason?: string;
  firewallInfo: {
    usingFirewall: boolean;
    firewallType?: string;
    rules?: string[];
  };
}

/** Internal raw entry before deduplication */
interface RawPortEntry {
  protocol: string;
  port: string;
  localAddress: string;
  foreignAddress: string;
  state: string | undefined;
  processId: string | undefined;
  command: string | undefined;
  uptime: string | undefined;
  serviceType: string;
  firewallInfo: {
    usingFirewall: boolean;
    firewallType?: string;
    rules?: string[];
  };
}

type FirewallInfo = {
  usingFirewall: boolean;
  firewallType?: string;
  rules?: string[];
};

interface SslCertificateInfo {
  domain: string;
  port: number;
  protocol: string;
  issuer: string;
  issuerCommonName?: string;
  issuerOrganization?: string;
  subject: string;
  subjectCommonName?: string;
  subjectOrganization?: string;
  validFrom: string;
  validUntil: string;
  daysUntilExpiry: number;
  isExpired: boolean;
  fingerprint: string;
  serialNumber: string;
  signatureAlgorithm: string;
  keySize?: number;
  sanDomains?: string[];
  certificateType?: string; // 'letsencrypt', 'cloudflare', 'self-signed', 'commercial', etc.
  isAutoRenewal?: boolean;
  renewalMethod?: string; // 'certbot', 'acme.sh', 'manual', etc.
  /** Where the cert was discovered */
  source?: "live" | "file" | "letsencrypt" | "nginx";
  certPath?: string;
  keyPath?: string;
  /** Let's Encrypt lineage directory name */
  lineage?: string;
  /** Nginx site names referencing this cert */
  nginxSites?: string[];
}

interface SslInfo {
  certificates: SslCertificateInfo[];
  scanTime: string;
  totalScanned: number;
  expiredCount: number;
  expiringSoonCount: number; // expiring within 30 days
  validCount: number;
  letsEncryptCount: number;
  selfSignedCount: number;
  liveCount: number;
  fileCount: number;
  insights: string[];
  tools: {
    openssl: boolean;
    certbot: boolean;
    acmeSh: boolean;
  };
  autoRenewal: {
    enabled: boolean;
    method?: string;
  };
}

const STANDARD_PORTS: { [key: string]: string } = {
  "20": "FTP Data",
  "21": "FTP Control",
  "22": "SSH",
  "23": "Telnet",
  "25": "SMTP",
  "53": "DNS",
  "67": "DHCP Server",
  "68": "DHCP Client",
  "80": "HTTP",
  "110": "POP3",
  "143": "IMAP",
  "323": "NTP",
  "443": "HTTPS",
  "465": "SMTPS",
  "587": "SMTP Submission",
  "631": "CUPS",
  "993": "IMAPS",
  "995": "POP3S",
  "1433": "MSSQL",
  "1521": "Oracle",
  "2049": "NFS",
  "2375": "Docker (insecure)",
  "2376": "Docker TLS",
  "3000": "Dev / Node",
  "3306": "MySQL",
  "3389": "RDP",
  "5432": "PostgreSQL",
  "5672": "RabbitMQ",
  "5900": "VNC",
  "6379": "Redis",
  "8080": "HTTP Alt",
  "8443": "HTTPS Alt",
  "9200": "Elasticsearch",
  "11211": "Memcached",
  "27017": "MongoDB",
};

/** Ports that are risky when bound publicly */
const HIGH_RISK_PUBLIC_PORTS = new Set([
  "21", "23", "2375", "3306", "3389", "5432", "5900", "6379", "9200", "11211", "27017",
]);
const MEDIUM_RISK_PUBLIC_PORTS = new Set([
  "25", "110", "143", "445", "1433", "1521", "2049", "3000", "5672", "8080",
]);

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Extract the numeric port from any address form:
 *   127.0.0.1:53, [::1]:53, *:53, 127.0.0.53%lo:53  → "53"
 */
function extractPort(address: string): string {
  const match = address.match(/:(\d+)$/);
  return match?.[1] ?? "";
}

function getServiceType(portNumber: string): string {
  return portNumber ? (STANDARD_PORTS[portNumber] ?? "Unknown") : "Unknown";
}

/**
 * Normalise a raw local-address into a display host string.
 * - Strips interface qualifiers (%lo, %eth0, etc.)
 * - Strips port suffix and IPv6 brackets
 * - Collapses "any" addresses (0.0.0.0, ::, *) to "*"
 */
function normaliseHost(address: string): string {
  // Remove port suffix
  let host = address.replace(/:(\d+)$/, "");
  // Remove IPv6 brackets
  host = host.replace(/^\[|\]$/g, "");
  // Remove interface qualifier
  host = host.replace(/%[^%]+$/, "");

  if (host === "0.0.0.0" || host === "::" || host === "*" || host === "") {
    return "*";
  }
  return host;
}

async function getProcessUptimes(
  client: SSHClient,
  pids: string[],
): Promise<Map<string, string>> {
  const map = new Map<string, string>();
  const unique = [...new Set(pids.filter((p) => /^\d+$/.test(p)))];
  if (!unique.length) return map;
  try {
    const { stdout } = await client.executeCommand(
      `ps -o pid=,etime= -p ${unique.join(",")}`,
    );
    for (const line of stdout.split("\n")) {
      const m = line.trim().match(/^(\d+)\s+(.+)$/);
      if (m?.[1] && m[2]) map.set(m[1], m[2].trim());
    }
  } catch {
    /* ignore */
  }
  return map;
}

function classifyExposure(addresses: string[]): "local" | "private" | "public" {
  if (addresses.includes("*")) return "public";
  const isLocal = (a: string) =>
    a === "127.0.0.1" || a === "::1" || a === "localhost";
  const isPrivate = (a: string) =>
    /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.|fd|fe80)/i.test(a);

  if (addresses.length && addresses.every(isLocal)) return "local";
  if (addresses.some((a) => !isLocal(a) && !isPrivate(a))) return "public";
  if (addresses.some(isPrivate)) return "private";
  return "local";
}

function classifyRisk(
  port: string,
  exposure: "local" | "private" | "public",
  serviceType: string,
): { risk: "low" | "medium" | "high"; riskReason?: string } {
  if (exposure !== "public") return { risk: "low" };
  if (HIGH_RISK_PUBLIC_PORTS.has(port)) {
    return {
      risk: "high",
      riskReason: `${serviceType || "Service"} on port ${port} is publicly reachable`,
    };
  }
  if (MEDIUM_RISK_PUBLIC_PORTS.has(port)) {
    return {
      risk: "medium",
      riskReason: `${serviceType || "Service"} on port ${port} is exposed publicly`,
    };
  }
  if (port === "22") {
    return {
      risk: "medium",
      riskReason: "SSH is publicly reachable — ensure key auth & fail2ban",
    };
  }
  return { risk: "low" };
}

function enrichPorts(ports: PortInfo[]): PortInfo[] {
  return ports.map((p) => {
    const exposure = classifyExposure(p.listenAddresses || []);
    const { risk, riskReason } = classifyRisk(
      p.port,
      exposure,
      p.serviceType || "Unknown",
    );
    return {
      ...p,
      exposure,
      risk,
      ...(riskReason ? { riskReason } : {}),
    };
  });
}

/**
 * Parses the `ss -tulnp` process field.
 * Format: users:(("nginx",pid=1234,fd=6))
 * Returns the first PID and command found.
 */
function parseSsProcessInfo(
  processField: string,
): { processId: string; command: string } | Record<string, never> {
  const match = processField.match(/\(\("([^"]+)",pid=(\d+)/);
  if (match && match[1] !== undefined && match[2] !== undefined) {
    return { command: match[1], processId: match[2] };
  }
  return {};
}

// ---------------------------------------------------------------------------
// Deduplication
// ---------------------------------------------------------------------------

/**
 * Merge raw entries so that IPv4 and IPv6 rows for the same
 * protocol + port + command are collapsed into one PortInfo,
 * with listenAddresses containing all unique hosts.
 *
 * e.g. 127.0.0.53%lo:53 and [::1]:53 → listenAddresses: ["127.0.0.53", "::1"]
 *      0.0.0.0:22  and :::22         → listenAddresses: ["*"]
 */
function deduplicatePorts(raw: RawPortEntry[]): PortInfo[] {
  const map = new Map<string, PortInfo>();

  for (const entry of raw) {
    const key = `${entry.protocol}:${entry.port}:${entry.command ?? ""}`;
    const host = normaliseHost(entry.localAddress);

    if (map.has(key)) {
      const existing = map.get(key)!;

      // If either address is wildcard, collapse everything to wildcard
      if (host === "*" || existing.listenAddresses.includes("*")) {
        existing.listenAddresses = ["*"];
      } else if (!existing.listenAddresses.includes(host)) {
        existing.listenAddresses.push(host);
      }

      // Prefer a real process ID / command over an absent one
      if (!existing.processId && entry.processId) {
        existing.processId = entry.processId;
        if (entry.command) existing.command = entry.command;
      }
      if (!existing.uptime && entry.uptime) {
        existing.uptime = entry.uptime;
      }
    } else {
      const portInfo: PortInfo = {
        protocol: entry.protocol,
        port: entry.port,
        listenAddresses: host === "*" ? ["*"] : [host],
        foreignAddress: entry.foreignAddress,
        serviceType: entry.serviceType,
        firewallInfo: entry.firewallInfo,
      };
      
      if (entry.state !== undefined) portInfo.state = entry.state;
      if (entry.processId !== undefined) portInfo.processId = entry.processId;
      if (entry.command !== undefined) portInfo.command = entry.command;
      if (entry.uptime !== undefined) portInfo.uptime = entry.uptime;
      
      map.set(key, portInfo);
    }
  }

  return Array.from(map.values());
}

// ---------------------------------------------------------------------------
// Firewall
// ---------------------------------------------------------------------------

async function getFirewallInfo(client: SSHClient): Promise<FirewallInfo> {
  try {
    const firewalls = ["ufw", "firewalld", "iptables"];

    for (const firewall of firewalls) {
      const { stdout, exitCode } = await client.executeCommand(
        `which ${firewall}`,
      );
      if (exitCode === 0 && stdout.trim()) {
        let rules: string[] = [];

        if (firewall === "ufw") {
          const { stdout: ufwRules } = await client.executeCommand(
            "ufw status numbered",
          );
          rules = ufwRules
            .split("\n")
            .filter((line) => line.trim() && !line.includes("Status:"));
        } else if (firewall === "firewalld") {
          const { stdout: firewalldRules } = await client.executeCommand(
            "firewall-cmd --list-all",
          );
          rules = firewalldRules.split("\n").filter((line) => line.trim());
        } else if (firewall === "iptables") {
          const { stdout: iptablesRules } =
            await client.executeCommand("iptables -L -n");
          rules = iptablesRules.split("\n").filter((line) => line.trim());
        }

        return { usingFirewall: true, firewallType: firewall, rules };
      }
    }

    return { usingFirewall: false };
  } catch {
    return { usingFirewall: false };
  }
}

// ---------------------------------------------------------------------------
// SSL/TLS Functions
// ---------------------------------------------------------------------------

function protocolForPort(port: number): string {
  if (port === 443 || port === 8443) return "HTTPS";
  if (port === 993) return "IMAPS";
  if (port === 995) return "POP3S";
  if (port === 465) return "SMTPS";
  if (port === 636) return "LDAPS";
  if (port === 587) return "SMTP";
  if (port === 0) return "FILE";
  return "TLS/SSL";
}

function extractDnField(dn: string, field: string): string | undefined {
  const re = new RegExp(`(?:^|,)\\s*${field}\\s*=\\s*([^,]+)`, "i");
  const m = dn.match(re);
  return m?.[1]?.trim();
}

/**
 * Parse certificate information from openssl output (-text and/or -subject/-issuer/-dates/-fingerprint/-serial)
 */
function parseCertificateInfo(
  domain: string,
  port: number,
  certOutput: string,
  extras?: Partial<SslCertificateInfo>
): SslCertificateInfo | null {
  try {
    const lines = certOutput.split("\n");
    const cert: Partial<SslCertificateInfo> = {
      domain,
      port,
      protocol: protocolForPort(port),
      issuer: "",
      subject: "",
      validFrom: "",
      validUntil: "",
      fingerprint: "",
      serialNumber: "",
      signatureAlgorithm: "",
      ...extras,
    };

    for (const line of lines) {
      const trimmedLine = line.trim();

      if (/^issuer=/i.test(trimmedLine) || /^Issuer:\s*/i.test(trimmedLine)) {
        cert.issuer = trimmedLine
          .replace(/^issuer=/i, "")
          .replace(/^Issuer:\s*/i, "")
          .trim();
        const issuerCn = extractDnField(cert.issuer, "CN");
        const issuerOrg = extractDnField(cert.issuer, "O");
        if (issuerCn) cert.issuerCommonName = issuerCn;
        if (issuerOrg) cert.issuerOrganization = issuerOrg;
      } else if (
        /^subject=/i.test(trimmedLine) ||
        /^Subject:\s*/i.test(trimmedLine)
      ) {
        cert.subject = trimmedLine
          .replace(/^subject=/i, "")
          .replace(/^Subject:\s*/i, "")
          .trim();
        const subjectCn = extractDnField(cert.subject, "CN");
        const subjectOrg = extractDnField(cert.subject, "O");
        if (subjectCn) cert.subjectCommonName = subjectCn;
        if (subjectOrg) cert.subjectOrganization = subjectOrg;
      } else if (/^notBefore=/i.test(trimmedLine)) {
        cert.validFrom = trimmedLine.replace(/^notBefore=/i, "").trim();
      } else if (/^notAfter=/i.test(trimmedLine)) {
        cert.validUntil = trimmedLine.replace(/^notAfter=/i, "").trim();
      } else if (/Not Before\s*:/i.test(trimmedLine)) {
        cert.validFrom = trimmedLine.split(/:/).slice(1).join(":").trim();
      } else if (/Not After\s*:/i.test(trimmedLine)) {
        cert.validUntil = trimmedLine.split(/:/).slice(1).join(":").trim();
      } else if (/Fingerprint=/i.test(trimmedLine)) {
        cert.fingerprint = trimmedLine.split(/=/).slice(1).join("=").trim();
      } else if (/^serial=/i.test(trimmedLine)) {
        cert.serialNumber = trimmedLine.replace(/^serial=/i, "").trim();
      } else if (/^Serial Number:/i.test(trimmedLine)) {
        const inline = trimmedLine.replace(/^Serial Number:\s*/i, "").trim();
        if (inline) cert.serialNumber = inline;
      } else if (/Signature Algorithm:/i.test(trimmedLine)) {
        const algo = trimmedLine.split(/Signature Algorithm:/i)[1]?.trim();
        if (algo) cert.signatureAlgorithm = algo;
      } else if (/Public-Key:/i.test(trimmedLine) || /Public Key Algorithm:/i.test(trimmedLine)) {
        const keySizeMatch = trimmedLine.match(/\((\d+)\s*bit/i);
        if (keySizeMatch?.[1]) cert.keySize = parseInt(keySizeMatch[1], 10);
      }
    }

    // Multi-line serial under "Serial Number:"
    if (!cert.serialNumber) {
      const serialBlock = certOutput.match(
        /Serial Number:\s*\n\s*([0-9a-f:]+)/i
      );
      if (serialBlock?.[1]) cert.serialNumber = serialBlock[1].trim();
    }

    const sanMatch = certOutput.match(
      /X509v3 Subject Alternative Name:\s*\n\s*(.+)/i
    );
    if (sanMatch?.[1]) {
      const dnsNames = sanMatch[1].match(/DNS:([^,\s]+)/gi);
      if (dnsNames) {
        cert.sanDomains = dnsNames.map((n) => n.replace(/^DNS:/i, ""));
      }
    }

    const issuerBlob = `${cert.issuer || ""} ${cert.issuerCommonName || ""} ${cert.issuerOrganization || ""}`.toLowerCase();
    if (
      issuerBlob.includes("let's encrypt") ||
      issuerBlob.includes("letsencrypt") ||
      extras?.source === "letsencrypt"
    ) {
      cert.certificateType = "letsencrypt";
    } else if (issuerBlob.includes("cloudflare")) {
      cert.certificateType = "cloudflare";
    } else if (issuerBlob.includes("amazon") || issuerBlob.includes("aws")) {
      cert.certificateType = "aws";
    } else if (issuerBlob.includes("google")) {
      cert.certificateType = "google";
    } else if (
      cert.issuerCommonName &&
      cert.subjectCommonName &&
      cert.issuerCommonName === cert.subjectCommonName
    ) {
      cert.certificateType = "self-signed";
    } else if (cert.issuer) {
      cert.certificateType = "commercial";
    }

    if (cert.validUntil) {
      try {
        const expiryDate = new Date(cert.validUntil);
        const diffTime = expiryDate.getTime() - Date.now();
        cert.daysUntilExpiry = Math.ceil(diffTime / (1000 * 60 * 60 * 24));
        cert.isExpired = (cert.daysUntilExpiry ?? 0) < 0;
      } catch {
        cert.daysUntilExpiry = 0;
        cert.isExpired = true;
      }
    } else {
      cert.daysUntilExpiry = 0;
      cert.isExpired = true;
    }

    if (!cert.domain || cert.domain === "localhost" || cert.domain === "127.0.0.1") {
      cert.domain =
        cert.subjectCommonName ||
        cert.sanDomains?.[0] ||
        cert.domain ||
        "unknown";
    }

    if (!cert.subject && !cert.issuer) return null;
    return cert as SslCertificateInfo;
  } catch {
    return null;
  }
}

async function checkAutoRenewal(
  client: SSHClient
): Promise<{ enabled: boolean; method?: string }> {
  try {
    const { stdout: certbotCron } = await client.executeCommand(
      "crontab -l 2>/dev/null | grep -i certbot || true"
    );
    const { stdout: certbotTimer } = await client.executeCommand(
      "systemctl list-timers --all 2>/dev/null | grep -i certbot || true"
    );
    const { stdout: certbotService } = await client.executeCommand(
      "systemctl is-enabled certbot.timer 2>/dev/null || true"
    );

    if (
      certbotCron.includes("certbot") ||
      certbotTimer.includes("certbot") ||
      /enabled|static/.test(certbotService)
    ) {
      return { enabled: true, method: "certbot" };
    }

    const { stdout: acmeCron } = await client.executeCommand(
      "crontab -l 2>/dev/null | grep -iE 'acme(\\.sh)?.*(--cron|renew)' || true"
    );
    if (/acme/i.test(acmeCron)) {
      return { enabled: true, method: "acme.sh" };
    }

    const { stdout: otherCron } = await client.executeCommand(
      "crontab -l 2>/dev/null | grep -iE '(ssl|cert).*renew|renew.*(ssl|cert)' || true"
    );
    if (otherCron.trim()) {
      return { enabled: true, method: "custom-script" };
    }

    return { enabled: false };
  } catch {
    return { enabled: false };
  }
}

async function detectSslTools(client: SSHClient) {
  const { stdout } = await client.executeCommand(
    [
      "command -v openssl >/dev/null && echo OPENSSL_OK || echo OPENSSL_NO",
      "command -v certbot >/dev/null && echo CERTBOT_OK || echo CERTBOT_NO",
      "(test -x ~/.acme.sh/acme.sh || command -v acme.sh >/dev/null) && echo ACME_OK || echo ACME_NO",
    ].join("; ")
  );
  return {
    openssl: stdout.includes("OPENSSL_OK"),
    certbot: stdout.includes("CERTBOT_OK"),
    acmeSh: stdout.includes("ACME_OK"),
  };
}

const OPENSSL_CERT_FLAGS =
  "-noout -subject -issuer -dates -fingerprint -sha256 -serial -text";

async function readCertFromPem(
  client: SSHClient,
  certPath: string,
  extras: Partial<SslCertificateInfo>,
  runCmd: (cmd: string) => Promise<{ stdout: string; stderr: string; exitCode: number }>
): Promise<SslCertificateInfo | null> {
  const { stdout, exitCode } = await runCmd(
    `openssl x509 -in ${shellQuote(certPath)} ${OPENSSL_CERT_FLAGS} 2>/dev/null`
  );
  if (exitCode !== 0 || !stdout.trim()) return null;

  const domainHint =
    extras.domain ||
    extras.lineage ||
    certPath.split("/").filter(Boolean).slice(-2, -1)[0] ||
    "unknown";

  return parseCertificateInfo(domainHint, extras.port ?? 0, stdout, {
    ...extras,
    certPath,
  });
}

async function getLiveCertificate(
  client: SSHClient,
  host: string,
  port: number,
  sni?: string
): Promise<SslCertificateInfo | null> {
  try {
    const serverName = sni || host;
    const { stdout, exitCode } = await client.executeCommand(
      `echo | timeout 8 openssl s_client -connect ${shellQuote(`${host}:${port}`)} -servername ${shellQuote(serverName)} 2>/dev/null | openssl x509 ${OPENSSL_CERT_FLAGS} 2>/dev/null`
    );
    if (exitCode !== 0 || !stdout.trim()) return null;
    const cert = parseCertificateInfo(serverName, port, stdout, {
      source: "live",
    });
    return cert;
  } catch {
    return null;
  }
}

async function discoverNginxSslPaths(
  client: SSHClient
): Promise<Array<{ certPath: string; keyPath?: string; sites: string[] }>> {
  const { stdout } = await client.executeCommand(
    `grep -rhoE --include='*.conf' 'ssl_certificate[[:space:]]+[^;]+;|ssl_certificate_key[[:space:]]+[^;]+;|server_name[[:space:]]+[^;]+;' /etc/nginx 2>/dev/null | head -400 || true`
  );

  const certToKey = new Map<string, string>();
  const certToSites = new Map<string, Set<string>>();
  let pendingSites: string[] = [];
  let lastCert: string | null = null;

  for (const raw of stdout.split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    if (line.startsWith("server_name")) {
      pendingSites = line
        .replace(/^server_name/, "")
        .replace(/;/g, "")
        .trim()
        .split(/\s+/)
        .filter((n) => n && n !== "_" && !n.startsWith("$"));
    } else if (line.startsWith("ssl_certificate_key")) {
      const keyPath = line
        .replace(/^ssl_certificate_key/, "")
        .replace(/;/g, "")
        .trim();
      if (lastCert && keyPath) certToKey.set(lastCert, keyPath);
    } else if (line.startsWith("ssl_certificate") && !line.startsWith("ssl_certificate_key")) {
      const certPath = line
        .replace(/^ssl_certificate/, "")
        .replace(/;/g, "")
        .trim();
      if (!certPath || certPath.includes("$")) continue;
      lastCert = certPath;
      if (!certToSites.has(certPath)) certToSites.set(certPath, new Set());
      for (const s of pendingSites) certToSites.get(certPath)!.add(s);
    }
  }

  return [...certToSites.entries()].map(([certPath, sites]) => {
    const entry: { certPath: string; keyPath?: string; sites: string[] } = {
      certPath,
      sites: [...sites],
    };
    const keyPath = certToKey.get(certPath);
    if (keyPath) entry.keyPath = keyPath;
    return entry;
  });
}

async function discoverLetsEncrypt(
  client: SSHClient,
  runCmd: (cmd: string) => Promise<{ stdout: string; stderr: string; exitCode: number }>
): Promise<SslCertificateInfo[]> {
  const { stdout: listOut } = await runCmd(
    "ls -1 /etc/letsencrypt/live 2>/dev/null || true"
  );
  const lineages = listOut
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l && l !== "README");

  const certs: SslCertificateInfo[] = [];
  for (const lineage of lineages) {
    const certPath = `/etc/letsencrypt/live/${lineage}/fullchain.pem`;
    const keyPath = `/etc/letsencrypt/live/${lineage}/privkey.pem`;
    const cert = await readCertFromPem(
      client,
      certPath,
      {
        domain: lineage,
        port: 0,
        source: "letsencrypt",
        lineage,
        keyPath,
        certificateType: "letsencrypt",
        renewalMethod: "certbot",
      },
      runCmd
    );
    if (cert) certs.push(cert);
  }
  return certs;
}

function certDedupeKey(cert: SslCertificateInfo): string {
  return (
    cert.fingerprint ||
    `${cert.certPath || ""}|${cert.serialNumber}|${cert.domain}|${cert.port}`
  );
}

function mergeCert(
  existing: SslCertificateInfo,
  incoming: SslCertificateInfo
): SslCertificateInfo {
  const merged = { ...existing };
  if (!merged.certPath && incoming.certPath) merged.certPath = incoming.certPath;
  if (!merged.keyPath && incoming.keyPath) merged.keyPath = incoming.keyPath;
  if (!merged.lineage && incoming.lineage) merged.lineage = incoming.lineage;
  if (
    incoming.source === "letsencrypt" ||
    (incoming.source === "nginx" && merged.source === "live") ||
    (incoming.source === "file" && merged.source === "live")
  ) {
    merged.source = incoming.source;
  }
  if (incoming.nginxSites?.length) {
    merged.nginxSites = [
      ...new Set([...(merged.nginxSites || []), ...incoming.nginxSites]),
    ];
  }
  if (incoming.port && (!merged.port || merged.port === 0)) {
    merged.port = incoming.port;
    merged.protocol = incoming.protocol || protocolForPort(incoming.port);
  }
  if (incoming.isAutoRenewal) {
    merged.isAutoRenewal = true;
    if (incoming.renewalMethod) merged.renewalMethod = incoming.renewalMethod;
  }
  return merged;
}

/**
 * Scan live TLS ports + on-disk certs (Let's Encrypt, nginx, common paths)
 */
async function scanSslCertificates(
  client: SSHClient,
  runCmd: (cmd: string) => Promise<{ stdout: string; stderr: string; exitCode: number }>
): Promise<SslInfo> {
  const byKey = new Map<string, SslCertificateInfo>();
  const push = (cert: SslCertificateInfo | null) => {
    if (!cert) return;
    const key = certDedupeKey(cert);
    const prev = byKey.get(key);
    byKey.set(key, prev ? mergeCert(prev, cert) : cert);
  };

  const tools = await detectSslTools(client);
  const autoRenewal = await checkAutoRenewal(client);

  const sslPorts = [443, 8443, 993, 995, 465, 636];

  try {
    const { stdout: ssOut } = await client.executeCommand("ss -tulnp 2>/dev/null || true");
    const listeningPorts = new Set(
      ssOut
        .split("\n")
        .filter((line) => /LISTEN/i.test(line))
        .map((line) => {
          const parts = line.trim().split(/\s+/);
          const localAddress = parts[4] || "";
          const portMatch = localAddress.match(/:(\d+)$/);
          return portMatch ? parseInt(portMatch[1]!, 10) : null;
        })
        .filter((p): p is number => p !== null)
    );

    // Nginx server_names for SNI probes
    const nginxPaths = await discoverNginxSslPaths(client);
    const sniHosts = [
      ...new Set(nginxPaths.flatMap((p) => p.sites).filter(Boolean)),
    ].slice(0, 12);

    for (const port of sslPorts) {
      if (!listeningPorts.has(port)) continue;
      const live = await getLiveCertificate(client, "127.0.0.1", port, "localhost");
      push(live);
      for (const host of sniHosts) {
        const cert = await getLiveCertificate(client, "127.0.0.1", port, host);
        push(cert);
      }
    }

    // Let's Encrypt live certs
    const leCerts = await discoverLetsEncrypt(client, runCmd);
    for (const c of leCerts) {
      if (autoRenewal.enabled) {
        c.isAutoRenewal = true;
        c.renewalMethod = autoRenewal.method || "certbot";
      } else if (tools.certbot) {
        c.isAutoRenewal = false;
        c.renewalMethod = "certbot";
      }
      push(c);
    }

    // Nginx-configured PEM files
    for (const entry of nginxPaths) {
      const cert = await readCertFromPem(
        client,
        entry.certPath,
        {
          domain: entry.sites[0] || "nginx",
          port: 0,
          source: entry.certPath.includes("/letsencrypt/")
            ? "letsencrypt"
            : "nginx",
          nginxSites: entry.sites,
          ...(entry.keyPath ? { keyPath: entry.keyPath } : {}),
        },
        runCmd
      );
      push(cert);
    }

    // Common local / snakeoil paths
    const commonPaths = [
      "/etc/ssl/certs/ssl-cert-snakeoil.pem",
      "/etc/ssl/local/server.crt",
      "/etc/ssl/certs/server.crt",
    ];
    for (const path of commonPaths) {
      const cert = await readCertFromPem(
        client,
        path,
        { domain: "local", port: 0, source: "file" },
        runCmd
      );
      push(cert);
    }
  } catch {
    // keep whatever was collected
  }

  const certificates = [...byKey.values()].map((cert) => {
    if (cert.certificateType === "letsencrypt" && autoRenewal.enabled) {
      return {
        ...cert,
        isAutoRenewal: true,
        renewalMethod: autoRenewal.method || cert.renewalMethod || "certbot",
      };
    }
    if (cert.isAutoRenewal == null) {
      return {
        ...cert,
        isAutoRenewal: false,
      };
    }
    return cert;
  });

  certificates.sort((a, b) => a.daysUntilExpiry - b.daysUntilExpiry);

  const expiredCount = certificates.filter((c) => c.isExpired).length;
  const expiringSoonCount = certificates.filter(
    (c) => !c.isExpired && c.daysUntilExpiry <= 30
  ).length;
  const validCount = certificates.filter(
    (c) => !c.isExpired && c.daysUntilExpiry > 30
  ).length;
  const letsEncryptCount = certificates.filter(
    (c) => c.certificateType === "letsencrypt"
  ).length;
  const selfSignedCount = certificates.filter(
    (c) => c.certificateType === "self-signed"
  ).length;
  const liveCount = certificates.filter((c) => c.source === "live").length;
  const fileCount = certificates.filter(
    (c) => c.source && c.source !== "live"
  ).length;

  const insights: string[] = [];
  if (expiredCount > 0) {
    insights.push(
      `${expiredCount} certificate${expiredCount === 1 ? "" : "s"} expired — renew or replace immediately.`
    );
  }
  if (expiringSoonCount > 0) {
    insights.push(
      `${expiringSoonCount} certificate${expiringSoonCount === 1 ? "" : "s"} expire within 30 days.`
    );
  }
  if (selfSignedCount > 0) {
    insights.push(
      `${selfSignedCount} self-signed certificate${selfSignedCount === 1 ? "" : "s"} detected — browsers will warn on public sites.`
    );
  }
  if (letsEncryptCount > 0 && !autoRenewal.enabled) {
    insights.push(
      "Let's Encrypt certs found but no auto-renewal timer/cron detected. Enable certbot.timer or a renew cron."
    );
  }
  if (autoRenewal.enabled) {
    insights.push(
      `Auto-renewal appears configured via ${autoRenewal.method || "unknown"}.`
    );
  }
  if (!tools.certbot && letsEncryptCount === 0) {
    insights.push(
      "Certbot is not installed. Install it to issue free Let's Encrypt certificates."
    );
  }
  if (certificates.length === 0) {
    insights.push(
      "No certificates found on common TLS ports or in /etc/letsencrypt / nginx configs."
    );
  }

  const result: SslInfo = {
    certificates,
    scanTime: new Date().toISOString(),
    totalScanned: certificates.length,
    expiredCount,
    expiringSoonCount,
    validCount,
    letsEncryptCount,
    selfSignedCount,
    liveCount,
    fileCount,
    insights,
    tools,
    autoRenewal: {
      enabled: autoRenewal.enabled,
    },
  };
  if (autoRenewal.method) result.autoRenewal.method = autoRenewal.method;
  return result;
}

// ---------------------------------------------------------------------------
// Per-command parsers
// ---------------------------------------------------------------------------

async function parseNetstat(
  client: SSHClient,
  lines: string[],
  firewallInfo: FirewallInfo,
): Promise<RawPortEntry[]> {
  const raw: RawPortEntry[] = [];

  const dataLines = lines.filter((line) => {
    const t = line.trim();
    return t.startsWith("tcp") || t.startsWith("udp");
  });

  for (const line of dataLines) {
    try {
      const parts = line.trim().split(/\s+/);
      if (parts.length < 5) continue;

      const protocol = (parts[0] ?? "").toLowerCase();
      const localAddress = parts[3] ?? "";
      const foreignAddress = parts[4] ?? "";
      if (!protocol || !localAddress || !foreignAddress) continue;

      // TCP has State at [5]; UDP does not
      const isTcp = protocol.startsWith("tcp");
      const state = isTcp ? parts[5] : undefined;
      const pidProgram = isTcp ? parts[6] : parts[5];

      let processId: string | undefined;
      let command: string | undefined;
      if (pidProgram) {
        const m = pidProgram.match(/^(\d+)\/(.+)$/);
        if (m) { processId = m[1]; command = m[2]; }
      }

      const port = extractPort(localAddress);

      const rawEntry: RawPortEntry = {
        protocol,
        port,
        localAddress,
        foreignAddress,
        state: undefined,
        processId: undefined,
        command: undefined,
        uptime: undefined,
        serviceType: getServiceType(port),
        firewallInfo,
      };
      
      if (state !== undefined) rawEntry.state = state;
      if (processId !== undefined) rawEntry.processId = processId;
      if (command !== undefined) rawEntry.command = command;
      
      raw.push(rawEntry);
    } catch { continue; }
  }

  return raw;
}

async function parseSs(
  client: SSHClient,
  lines: string[],
  firewallInfo: FirewallInfo,
): Promise<RawPortEntry[]> {
  const raw: RawPortEntry[] = [];

  // Only data lines (not header)
  const dataLines = lines.filter((line) => {
    const t = line.trim();
    return t.startsWith("tcp") || t.startsWith("udp");
  });

  for (const line of dataLines) {
    try {
      // Split to at most 7 parts so the process field (col 6+) stays together
      const parts = line.trim().split(/\s+/, 7);
      const fullParts = line.trim().split(/\s+/);
      // Process field may contain spaces inside parentheses; rejoin beyond index 6
      const processField =
        fullParts.length > 6 ? fullParts.slice(6).join("") : "";

      if (parts.length < 5) continue;

      const protocol = (parts[0] ?? "").toLowerCase();
      const state = parts[1]; // LISTEN / UNCONN / ESTAB
      // parts[2] = Recv-Q, parts[3] = Send-Q
      const localAddress = parts[4];
      const foreignAddress = parts[5] ?? "*:*";

      if (!protocol || !localAddress) continue;

      const { processId, command } = parseSsProcessInfo(processField);
      const port = extractPort(localAddress);

      const rawEntry: RawPortEntry = {
        protocol,
        port,
        localAddress,
        foreignAddress,
        state: undefined,
        processId: undefined,
        command: undefined,
        uptime: undefined,
        serviceType: getServiceType(port),
        firewallInfo,
      };
      
      // "UNCONN" on UDP is not meaningful to surface
      if (state && state !== "UNCONN") rawEntry.state = state;
      if (processId !== undefined) rawEntry.processId = processId;
      if (command !== undefined) rawEntry.command = command;
      
      raw.push(rawEntry);
    } catch { continue; }
  }

  return raw;
}

async function parseLsof(
  client: SSHClient,
  lines: string[],
  firewallInfo: FirewallInfo,
): Promise<RawPortEntry[]> {
  const raw: RawPortEntry[] = [];

  const dataLines = lines.filter(
    (line) => line.trim() && !line.startsWith("COMMAND"),
  );

  for (const line of dataLines) {
    try {
      const parts = line.trim().split(/\s+/);
      if (parts.length < 9) continue;

      const command = parts[0];
      const processId = parts[1];

      // parts[4] = TYPE (IPv4/IPv6), parts[7] = NODE (TCP/UDP), parts[8] = NAME
      const typeField = parts[4]?.toUpperCase();
      if (typeField !== "IPV4" && typeField !== "IPV6") continue;

      const protocol = parts[7]?.toLowerCase() ?? "";
      if (protocol !== "tcp" && protocol !== "udp") continue;

      const nameField = parts[8];
      if (!nameField) continue;

      // State is in parentheses at end: "*:80 (LISTEN)"
      const stateMatch = nameField.match(/\(([^)]+)\)$/);
      const state = stateMatch ? stateMatch[1] : undefined;
      const addressPart = nameField.replace(/\s*\([^)]+\)$/, "");

      // Split on "->" for connected sockets; listening sockets have no "->"
      const splitAddr = addressPart.split("->");
      const localAddress = splitAddr[0];
      const foreignAddress = splitAddr[1] ?? "*:*";
      if (!localAddress) continue;

      const port = extractPort(localAddress);

      const rawEntry: RawPortEntry = {
        protocol,
        port,
        localAddress,
        foreignAddress,
        state: undefined,
        processId: undefined,
        command: undefined,
        uptime: undefined,
        serviceType: getServiceType(port),
        firewallInfo,
      };
      
      if (state !== undefined) rawEntry.state = state;
      if (processId !== undefined) rawEntry.processId = processId;
      if (command !== undefined) rawEntry.command = command;
      
      raw.push(rawEntry);
    } catch { continue; }
  }

  return raw;
}

// ---------------------------------------------------------------------------
// Main parse dispatcher
// ---------------------------------------------------------------------------

async function parseNetstatOutput(
  client: SSHClient,
  output: string,
  firewallInfo: FirewallInfo,
  commandUsed: string,
): Promise<PortInfo[]> {
  const lines = output.split("\n");
  let raw: RawPortEntry[] = [];

  if (commandUsed === "netstat") {
    raw = await parseNetstat(client, lines, firewallInfo);
  } else if (commandUsed === "ss") {
    raw = await parseSs(client, lines, firewallInfo);
  } else if (commandUsed === "lsof") {
    raw = await parseLsof(client, lines, firewallInfo);
  }

  const ports = enrichPorts(deduplicatePorts(raw));

  // Attach process uptimes in one SSH round-trip
  const pids = ports
    .map((p) => p.processId)
    .filter((p): p is string => Boolean(p));
  const uptimes = await getProcessUptimes(client, pids);
  for (const p of ports) {
    if (p.processId && uptimes.has(p.processId)) {
      const etime = uptimes.get(p.processId);
      if (etime) p.uptime = etime;
    }
  }

  return ports;
}

async function getConnectionStats(client: SSHClient): Promise<{
  establishedTcp: number;
  timeWaitTcp: number;
  listeningTcp: number;
  listeningUdp: number;
  rawSummary: string;
}> {
  const stats = {
    establishedTcp: 0,
    timeWaitTcp: 0,
    listeningTcp: 0,
    listeningUdp: 0,
    rawSummary: "",
  };
  try {
    const { stdout } = await client.executeCommand(
      `ss -s 2>/dev/null; echo '---'; ss -H -tan state established 2>/dev/null | wc -l; echo '---'; ss -H -tan state time-wait 2>/dev/null | wc -l`,
    );
    const parts = stdout.split("---").map((s) => s.trim());
    stats.rawSummary = parts[0] || "";
    stats.establishedTcp = parseInt(parts[1] || "0", 10) || 0;
    stats.timeWaitTcp = parseInt(parts[2] || "0", 10) || 0;
  } catch {
    /* ignore */
  }
  return stats;
}

function buildPortsSummary(ports: PortInfo[]) {
  const tcp = ports.filter((p) => p.protocol.startsWith("tcp")).length;
  const udp = ports.filter((p) => p.protocol.startsWith("udp")).length;
  const publicCount = ports.filter((p) => p.exposure === "public").length;
  const localCount = ports.filter((p) => p.exposure === "local").length;
  const privateCount = ports.filter((p) => p.exposure === "private").length;
  const highRisk = ports.filter((p) => p.risk === "high").length;
  const mediumRisk = ports.filter((p) => p.risk === "medium").length;
  const knownServices = ports.filter(
    (p) => p.serviceType && p.serviceType !== "Unknown",
  ).length;

  return {
    totalListening: ports.length,
    tcp,
    udp,
    publicCount,
    localCount,
    privateCount,
    highRisk,
    mediumRisk,
    knownServices,
  };
}

// ---------------------------------------------------------------------------
// Network properties (interfaces, routes, DNS, identity)
// ---------------------------------------------------------------------------

interface NetAddress {
  family: "inet" | "inet6" | "link" | string;
  address: string;
  prefix: number;
  scope?: string;
}

interface NetInterface {
  name: string;
  index?: number;
  state: string;
  mtu?: number;
  mac?: string;
  flags: string[];
  addresses: NetAddress[];
  rxBytes: number;
  txBytes: number;
  rxPackets: number;
  txPackets: number;
  rxErrors: number;
  txErrors: number;
  rxDropped: number;
  txDropped: number;
  speedMbps?: number | null;
  duplex?: string;
  carrier?: boolean;
  kind?: string; // bridge, bond, vlan, tun, etc.
  master?: string;
  isLoopback: boolean;
  isUp: boolean;
}

interface NetRoute {
  destination: string;
  gateway?: string;
  device?: string;
  protocol?: string;
  scope?: string;
  metric?: number;
  family: "inet" | "inet6";
  isDefault: boolean;
}

interface DnsInfo {
  nameservers: string[];
  search: string[];
  options: string[];
  resolvConf: string;
  systemdResolved?: string;
}

interface NetworkIdentity {
  hostname: string;
  fqdn: string;
  hosts: string[];
  machineId?: string;
  kernel?: string;
  publicIpv4?: string;
  publicIpv6?: string;
  primaryIpv4?: string[];
  primaryIpv6?: string[];
}

interface NetworkUserContext {
  username: string;
  uid?: string;
  groups: string[];
  sshClientIp?: string;
  sshClientPort?: string;
  sshServerPort?: string;
  tty?: string;
  sessions: Array<{
    user: string;
    line: string;
    host: string;
    since?: string;
  }>;
}

interface NetworkProperties {
  scannedAt: string;
  identity: NetworkIdentity;
  interfaces: NetInterface[];
  routes: NetRoute[];
  dns: DnsInfo;
  user: NetworkUserContext;
  summary: {
    interfaceCount: number;
    upCount: number;
    ipv4Count: number;
    ipv6Count: number;
    defaultGateway?: string;
    defaultDevice?: string;
  };
  insights: string[];
  raw?: {
    ipAddr?: string;
    ipRoute?: string;
  };
}

function parseBytes(n: unknown): number {
  const v = typeof n === "number" ? n : parseInt(String(n || 0), 10);
  return Number.isFinite(v) ? v : 0;
}

function parseIpJsonAddr(stdout: string): NetInterface[] {
  try {
    const data = JSON.parse(stdout) as Array<Record<string, unknown>>;
    return data.map((iface) => {
      const flags = Array.isArray(iface.flags)
        ? (iface.flags as string[])
        : String(iface.flags || "")
            .split(",")
            .map((f) => f.trim())
            .filter(Boolean);
      const addrInfo = Array.isArray(iface.addr_info)
        ? (iface.addr_info as Array<Record<string, unknown>>)
        : [];
      const addresses: NetAddress[] = addrInfo.map((a) => {
        const entry: NetAddress = {
          family: String(a.family || ""),
          address: String(a.local || a.address || ""),
          prefix: parseBytes(a.prefixlen),
        };
        if (a.scope) entry.scope = String(a.scope);
        return entry;
      });
      const stats = (iface.stats64 || iface.stats) as
        | Record<string, Record<string, unknown>>
        | undefined;
      const rx = stats?.rx || {};
      const tx = stats?.tx || {};
      const name = String(iface.ifname || "");
      const state = String(iface.operstate || "unknown").toUpperCase();
      const linkinfo = iface.linkinfo as Record<string, unknown> | undefined;
      const infoData = linkinfo?.info_data as Record<string, unknown> | undefined;

      const result: NetInterface = {
        name,
        state,
        flags,
        addresses,
        rxBytes: parseBytes(rx.bytes),
        txBytes: parseBytes(tx.bytes),
        rxPackets: parseBytes(rx.packets),
        txPackets: parseBytes(tx.packets),
        rxErrors: parseBytes(rx.errors),
        txErrors: parseBytes(tx.errors),
        rxDropped: parseBytes(rx.dropped),
        txDropped: parseBytes(tx.dropped),
        isLoopback: flags.includes("LOOPBACK") || name === "lo",
        isUp: state === "UP" || flags.includes("UP"),
      };
      if (iface.ifindex != null) result.index = parseBytes(iface.ifindex);
      if (iface.mtu != null) result.mtu = parseBytes(iface.mtu);
      if (iface.address) result.mac = String(iface.address);
      if (iface.master) result.master = String(iface.master);
      if (linkinfo?.info_kind) result.kind = String(linkinfo.info_kind);
      if (iface.link_type) result.kind = result.kind || String(iface.link_type);
      if (typeof iface.carrier === "boolean") result.carrier = iface.carrier;
      if (infoData?.speed != null) {
        const speed = parseBytes(infoData.speed);
        result.speedMbps = speed > 0 ? speed : null;
      }
      return result;
    });
  } catch {
    return [];
  }
}

function parseIpJsonRoutes(stdout: string, family: "inet" | "inet6"): NetRoute[] {
  try {
    const data = JSON.parse(stdout) as Array<Record<string, unknown>>;
    return data.map((r) => {
      const dst = r.dst != null ? String(r.dst) : "default";
      const route: NetRoute = {
        destination: dst === "default" ? "default" : dst,
        family,
        isDefault: dst === "default" || !r.dst,
      };
      if (r.gateway != null) route.gateway = String(r.gateway);
      if (r.dev != null) route.device = String(r.dev);
      if (r.protocol != null) route.protocol = String(r.protocol);
      if (r.scope != null) route.scope = String(r.scope);
      if (r.metric != null) route.metric = parseBytes(r.metric);
      return route;
    });
  } catch {
    return [];
  }
}

function parseResolvConf(text: string): Omit<DnsInfo, "resolvConf" | "systemdResolved"> {
  const nameservers: string[] = [];
  const search: string[] = [];
  const options: string[] = [];
  for (const line of text.split("\n")) {
    const t = line.trim();
    if (!t || t.startsWith("#")) continue;
    const [key, ...rest] = t.split(/\s+/);
    if (key === "nameserver" && rest[0]) nameservers.push(rest[0]);
    else if ((key === "search" || key === "domain") && rest.length) {
      search.push(...rest);
    } else if (key === "options" && rest.length) {
      options.push(...rest);
    }
  }
  return { nameservers, search, options };
}

function shLoginNet(script: string): string {
  const clean = script.replace(/\r/g, "").replace(/^\n+/, "");
  const b64 = Buffer.from(clean, "utf8").toString("base64");
  return `bash -lc ${JSON.stringify(`echo ${b64} | base64 -d | bash`)}`;
}

async function executeWithTimeout(
  client: SSHClient,
  command: string,
  timeoutMs = 15000
): Promise<{ stdout: string; stderr: string; exitCode: number }> {
  return Promise.race([
    client.executeCommand(command),
    new Promise<never>((_, reject) =>
      setTimeout(
        () =>
          reject(
            new Error(`Network properties scan timed out after ${timeoutMs}ms`)
          ),
        timeoutMs
      )
    ),
  ]);
}

export async function gatherNetworkProperties(
  client: SSHClient
): Promise<NetworkProperties> {
  // Single base64-wrapped remote script — one SSH channel, hard ceilings on slow cmds
  const script = `
set +e
echo "###LWGUI:ADDR###"
_addr=$(ip -j -s addr 2>/dev/null || ip -j addr 2>/dev/null || true)
printf '%s\\n' "\${_addr}"

echo "###LWGUI:LINK###"
_link=$(ip -j -s link 2>/dev/null || true)
printf '%s\\n' "\${_link}"

echo "###LWGUI:ROUTE4###"
_route4=$(ip -j route 2>/dev/null || true)
printf '%s\\n' "\${_route4}"

echo "###LWGUI:ROUTE6###"
_route6=$(ip -j -6 route 2>/dev/null || true)
printf '%s\\n' "\${_route6}"

echo "###LWGUI:RESOLV###"
cat /etc/resolv.conf 2>/dev/null || true

echo "###LWGUI:HOSTNAME###"
timeout 2 hostname 2>/dev/null || hostname 2>/dev/null || true

echo "###LWGUI:FQDN###"
timeout 2 hostname -f 2>/dev/null || timeout 2 hostname 2>/dev/null || true

echo "###LWGUI:HOSTS###"
timeout 2 hostname -I 2>/dev/null || true

echo "###LWGUI:MACHINE###"
cat /etc/machine-id 2>/dev/null || true

echo "###LWGUI:KERNEL###"
uname -sr 2>/dev/null || true

echo "###LWGUI:WHO###"
timeout 2 who 2>/dev/null || true

echo "###LWGUI:ID###"
id 2>/dev/null || true

echo "###LWGUI:SSHENV###"
printf '%s|%s|%s\\n' "\${SSH_CLIENT-}" "\${SSH_CONNECTION-}" "\${SSH_TTY-}"

echo "###LWGUI:FALLBACK###"
_addr_trim=$(printf '%s' "\${_addr}" | tr -d '[:space:]')
if [ -z "\${_addr_trim}" ] || [ "\${_addr_trim}" = "[]" ]; then
  ip -o link show 2>/dev/null; echo '---'; ip -o -4 addr show 2>/dev/null; echo '---'; ip -o -6 addr show 2>/dev/null; echo '---'; cat /proc/net/dev 2>/dev/null || true
fi

echo "###LWGUI:ROUTEFALLBACK###"
_r4_trim=$(printf '%s' "\${_route4}" | tr -d '[:space:]')
_r6_trim=$(printf '%s' "\${_route6}" | tr -d '[:space:]')
if { [ -z "\${_r4_trim}" ] || [ "\${_r4_trim}" = "[]" ]; } && { [ -z "\${_r6_trim}" ] || [ "\${_r6_trim}" = "[]" ]; }; then
  ip route 2>/dev/null; echo '---'; ip -6 route 2>/dev/null || true
fi

echo "###LWGUI:PUBLIC4###"
timeout 2 curl -4 -fsS ifconfig.me 2>/dev/null || true
`;

  const { stdout: batchOut } = await executeWithTimeout(
    client,
    shLoginNet(script),
    15000
  );
  const sec = splitMarked(batchOut);

  const public4 = (sec.PUBLIC4 || "").trim().split(/\s+/)[0] || "";

  const addrJson = { stdout: sec.ADDR || "" };
  const linkJson = { stdout: sec.LINK || "" };
  const route4 = { stdout: sec.ROUTE4 || "" };
  const route6 = { stdout: sec.ROUTE6 || "" };
  const resolv = { stdout: sec.RESOLV || "" };
  const hostnameOut = { stdout: sec.HOSTNAME || "" };
  const fqdnOut = { stdout: sec.FQDN || "" };
  const hostsOut = { stdout: sec.HOSTS || "" };
  const machineIdOut = { stdout: sec.MACHINE || "" };
  const kernelOut = { stdout: sec.KERNEL || "" };
  const primaryIps = { stdout: sec.HOSTS || "" };
  const whoOut = { stdout: sec.WHO || "" };
  const idOut = { stdout: sec.ID || "" };
  const sshEnv = { stdout: sec.SSHENV || "" };

  let interfaces = parseIpJsonAddr(addrJson.stdout.trim());
  // Merge stats from link JSON if addr lacked stats64
  if (linkJson.stdout.trim()) {
    try {
      const links = JSON.parse(linkJson.stdout) as Array<Record<string, unknown>>;
      const byName = new Map(interfaces.map((i) => [i.name, i]));
      for (const link of links) {
        const name = String(link.ifname || "");
        const existing = byName.get(name);
        const stats = (link.stats64 || link.stats) as
          | Record<string, Record<string, unknown>>
          | undefined;
        if (existing && stats) {
          existing.rxBytes = existing.rxBytes || parseBytes(stats.rx?.bytes);
          existing.txBytes = existing.txBytes || parseBytes(stats.tx?.bytes);
          existing.rxPackets = existing.rxPackets || parseBytes(stats.rx?.packets);
          existing.txPackets = existing.txPackets || parseBytes(stats.tx?.packets);
          existing.rxErrors = existing.rxErrors || parseBytes(stats.rx?.errors);
          existing.txErrors = existing.txErrors || parseBytes(stats.tx?.errors);
          existing.rxDropped = existing.rxDropped || parseBytes(stats.rx?.dropped);
          existing.txDropped = existing.txDropped || parseBytes(stats.tx?.dropped);
        }
        if (existing && link.address && !existing.mac) {
          existing.mac = String(link.address);
        }
      }
    } catch {
      /* ignore */
    }
  }

  // Fallback without JSON
  if (interfaces.length === 0) {
    const stdout = sec.FALLBACK || "";
    const [linkPart = "", v4Part = "", v6Part = "", devPart = ""] =
      stdout.split("---");
    const map = new Map<string, NetInterface>();
    for (const line of linkPart.split("\n")) {
      const m = line.match(/^\d+:\s+([^:@]+)[@:]/);
      if (!m?.[1]) continue;
      const name = m[1].trim();
      const stateMatch = line.match(/\bstate\s+(\w+)/i);
      const mtuMatch = line.match(/\bmtu\s+(\d+)/i);
      const macMatch = line.match(/\blink\/\w+\s+([0-9a-f:]+)/i);
      const flagsMatch = line.match(/<([^>]+)>/);
      const flags = flagsMatch?.[1]?.split(",") || [];
      const iface: NetInterface = {
        name,
        state: (stateMatch?.[1] || "UNKNOWN").toUpperCase(),
        flags,
        addresses: [],
        rxBytes: 0,
        txBytes: 0,
        rxPackets: 0,
        txPackets: 0,
        rxErrors: 0,
        txErrors: 0,
        rxDropped: 0,
        txDropped: 0,
        isLoopback: flags.includes("LOOPBACK") || name === "lo",
        isUp: /UP/i.test(stateMatch?.[1] || "") || flags.includes("UP"),
      };
      if (mtuMatch?.[1]) iface.mtu = parseInt(mtuMatch[1], 10);
      if (macMatch?.[1] && macMatch[1] !== "00:00:00:00:00:00") {
        iface.mac = macMatch[1];
      }
      map.set(name, iface);
    }
    for (const line of v4Part.split("\n")) {
      const parts = line.trim().split(/\s+/);
      if (parts.length < 4) continue;
      const name = parts[1];
      const cidr = parts[3];
      if (!name || !cidr || !map.has(name)) continue;
      const [address, prefix] = cidr.split("/");
      if (!address) continue;
      map.get(name)!.addresses.push({
        family: "inet",
        address,
        prefix: parseInt(prefix || "32", 10),
      });
    }
    for (const line of v6Part.split("\n")) {
      const parts = line.trim().split(/\s+/);
      if (parts.length < 4) continue;
      const name = parts[1];
      const cidr = parts[3];
      if (!name || !cidr || !map.has(name)) continue;
      const [address, prefix] = cidr.split("/");
      if (!address) continue;
      map.get(name)!.addresses.push({
        family: "inet6",
        address,
        prefix: parseInt(prefix || "128", 10),
      });
    }
    for (const line of devPart.split("\n").slice(2)) {
      const cleaned = line.replace(":", " ").trim().split(/\s+/);
      if (cleaned.length < 10) continue;
      const name = cleaned[0];
      const iface = name ? map.get(name) : undefined;
      if (!iface) continue;
      iface.rxBytes = parseBytes(cleaned[1]);
      iface.rxPackets = parseBytes(cleaned[2]);
      iface.rxErrors = parseBytes(cleaned[3]);
      iface.rxDropped = parseBytes(cleaned[4]);
      iface.txBytes = parseBytes(cleaned[9]);
      iface.txPackets = parseBytes(cleaned[10]);
      iface.txErrors = parseBytes(cleaned[11]);
      iface.txDropped = parseBytes(cleaned[12]);
    }
    interfaces = [...map.values()];
  }

  const routes = [
    ...parseIpJsonRoutes(route4.stdout.trim(), "inet"),
    ...parseIpJsonRoutes(route6.stdout.trim(), "inet6"),
  ];
  if (routes.length === 0) {
    const stdout = sec.ROUTEFALLBACK || "";
    const [r4 = "", r6 = ""] = stdout.split("---");
    for (const [text, family] of [
      [r4, "inet"],
      [r6, "inet6"],
    ] as const) {
      for (const line of text.split("\n")) {
        const t = line.trim();
        if (!t) continue;
        const parts = t.split(/\s+/);
        const destination = parts[0] || "default";
        const route: NetRoute = {
          destination,
          family,
          isDefault: destination === "default",
        };
        const viaIdx = parts.indexOf("via");
        const via = viaIdx >= 0 ? parts[viaIdx + 1] : undefined;
        if (via) route.gateway = via;
        const devIdx = parts.indexOf("dev");
        const dev = devIdx >= 0 ? parts[devIdx + 1] : undefined;
        if (dev) route.device = dev;
        const metricIdx = parts.indexOf("metric");
        const metricRaw = metricIdx >= 0 ? parts[metricIdx + 1] : undefined;
        if (metricRaw) {
          route.metric = parseInt(metricRaw, 10);
        }
        routes.push(route);
      }
    }
  }

  const dnsParsed = parseResolvConf(resolv.stdout);
  const dns: DnsInfo = {
    ...dnsParsed,
    resolvConf: resolv.stdout.trim(),
  };
  // resolvectl skipped by default for speed; UI toggle still works with empty data

  const allHostIps = (hostsOut.stdout || primaryIps.stdout || "")
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  const primaryIpv4 = allHostIps.filter((ip) => ip.includes(".") && !ip.includes(":"));
  const primaryIpv6 = allHostIps.filter((ip) => ip.includes(":"));

  const identity: NetworkIdentity = {
    hostname: hostnameOut.stdout.trim() || "unknown",
    fqdn: fqdnOut.stdout.trim() || hostnameOut.stdout.trim() || "unknown",
    hosts: allHostIps,
    primaryIpv4,
    primaryIpv6,
  };
  const mid = machineIdOut.stdout.trim();
  if (mid) identity.machineId = mid;
  const kern = kernelOut.stdout.trim();
  if (kern) identity.kernel = kern;
  if (public4 && /^[\d.]+$/.test(public4)) identity.publicIpv4 = public4;

  // User / SSH session context
  const [sshClient, sshConnection, sshTty] = (sshEnv.stdout || "").trim().split("|");
  const sshClientParts = (sshClient || "").trim().split(/\s+/).filter(Boolean);
  const sshConnParts = (sshConnection || "").trim().split(/\s+/).filter(Boolean);
  const idText = idOut.stdout.trim();
  const userMatch = idText.match(/uid=\d+\(([^)]+)\)/);
  const uidMatch = idText.match(/uid=(\d+)/);
  const groups =
    idText
      .match(/groups=([^]*)$/)?.[1]
      ?.split(",")
      .map((g) => {
        const m = g.match(/\d+\(([^)]+)\)/);
        return m?.[1] || g.trim();
      })
      .filter(Boolean) || [];

  const sessions: NetworkUserContext["sessions"] = [];
  for (const line of whoOut.stdout.split("\n")) {
    const t = line.trim();
    if (!t) continue;
    const parts = t.split(/\s+/);
    if (parts.length < 2) continue;
    const hostMatch = t.match(/\(([^)]+)\)\s*$/);
    sessions.push({
      user: parts[0]!,
      line: parts[1]!,
      host: hostMatch?.[1] || (parts.length >= 5 ? parts[parts.length - 1]! : ""),
      since: parts.slice(2, 5).join(" "),
    });
  }

  const user: NetworkUserContext = {
    username: userMatch?.[1] || "unknown",
    groups,
    sessions,
  };
  if (uidMatch?.[1]) user.uid = uidMatch[1];
  if (sshClientParts[0]) user.sshClientIp = sshClientParts[0];
  if (sshClientParts[1]) user.sshClientPort = sshClientParts[1];
  if (sshClientParts[2]) user.sshServerPort = sshClientParts[2];
  else if (sshConnParts[3]) user.sshServerPort = sshConnParts[3];
  if (sshTty) user.tty = sshTty.trim();

  const defaultRoute = routes.find((r) => r.isDefault && r.family === "inet");

  const summary: NetworkProperties["summary"] = {
    interfaceCount: interfaces.length,
    upCount: interfaces.filter((i) => i.isUp && !i.isLoopback).length,
    ipv4Count: interfaces.reduce(
      (n, i) => n + i.addresses.filter((a) => a.family === "inet").length,
      0
    ),
    ipv6Count: interfaces.reduce(
      (n, i) => n + i.addresses.filter((a) => String(a.family).includes("6")).length,
      0
    ),
  };
  if (defaultRoute?.gateway) summary.defaultGateway = defaultRoute.gateway;
  if (defaultRoute?.device) summary.defaultDevice = defaultRoute.device;

  const insights: string[] = [];
  if (!defaultRoute) {
    insights.push("No IPv4 default route found — outbound internet may be unavailable.");
  } else if (defaultRoute.gateway) {
    insights.push(
      `Default gateway ${defaultRoute.gateway}${defaultRoute.device ? ` via ${defaultRoute.device}` : ""}.`
    );
  }
  if (dns.nameservers.length === 0) {
    insights.push("No DNS nameservers in /etc/resolv.conf.");
  } else {
    insights.push(`DNS: ${dns.nameservers.slice(0, 3).join(", ")}.`);
  }
  if (identity.publicIpv4) {
    insights.push(`Public IPv4 appears to be ${identity.publicIpv4}.`);
  }
  const down = interfaces.filter((i) => !i.isLoopback && !i.isUp);
  if (down.length) {
    insights.push(
      `${down.length} non-loopback interface${down.length === 1 ? "" : "s"} down: ${down
        .map((i) => i.name)
        .slice(0, 5)
        .join(", ")}.`
    );
  }
  const errIfaces = interfaces.filter(
    (i) => !i.isLoopback && (i.rxErrors > 0 || i.txErrors > 0)
  );
  if (errIfaces.length) {
    insights.push(
      `Interface errors on ${errIfaces.map((i) => i.name).join(", ")} — check cabling/driver.`
    );
  }
  if (user.sshClientIp) {
    insights.push(`Current SSH session from ${user.sshClientIp}.`);
  }

  return {
    scannedAt: new Date().toISOString(),
    identity,
    interfaces: interfaces.sort((a, b) => {
      if (a.isLoopback !== b.isLoopback) return a.isLoopback ? 1 : -1;
      if (a.isUp !== b.isUp) return a.isUp ? -1 : 1;
      return a.name.localeCompare(b.name);
    }),
    routes,
    dns,
    user,
    summary,
    insights,
  };
}

// ---------------------------------------------------------------------------
// Socket registration
// ---------------------------------------------------------------------------

export function registerNetworkActions(client: SSHClient, socket: Socket) {
  let propertiesCache: { data: NetworkProperties; at: number } | null = null;
  const PROPERTIES_TTL_MS = 3000;

  socket.on("network:action:properties", async () => {
    try {
      const now = Date.now();
      if (propertiesCache && now - propertiesCache.at < PROPERTIES_TTL_MS) {
        socket.emit("network:action:properties", {
          success: true,
          data: propertiesCache.data,
        });
        return;
      }
      const data = await gatherNetworkProperties(client);
      propertiesCache = { data, at: Date.now() };
      socket.emit("network:action:properties", {
        success: true,
        data,
      });
    } catch (error) {
      socket.emit("network:action:properties", {
        success: false,
        error: error instanceof Error ? error.message : "Unknown error",
      });
    }
  });

  socket.on("network:action:netstatPorts", async () => {
    try {
      let netstatOutput: string;
      let commandUsed: string;

      try {
        const { stdout, exitCode } =
          await client.executeCommand("netstat -tulnp");
        if (exitCode === 0 && stdout.trim()) {
          netstatOutput = stdout;
          commandUsed = "netstat";
        } else throw new Error("netstat failed");
      } catch {
        try {
          const { stdout, exitCode } =
            await client.executeCommand("ss -tulnp");
          if (exitCode === 0 && stdout.trim()) {
            netstatOutput = stdout;
            commandUsed = "ss";
          } else throw new Error("ss failed");
        } catch {
          try {
            const { stdout, exitCode } =
              await client.executeCommand("lsof -i -P -n");
            if (exitCode === 0 && stdout.trim()) {
              netstatOutput = stdout;
              commandUsed = "lsof";
            } else throw new Error("lsof failed");
          } catch {
            socket.emit("network:action:netstatPorts", {
              error:
                "Neither netstat, ss, nor lsof commands are available on this system",
            });
            return;
          }
        }
      }

      const firewallInfo = await getFirewallInfo(client);
      const [ports, connStats] = await Promise.all([
        parseNetstatOutput(client, netstatOutput, firewallInfo, commandUsed),
        getConnectionStats(client),
      ]);

      const summary = {
        ...buildPortsSummary(ports),
        establishedTcp: connStats.establishedTcp,
        timeWaitTcp: connStats.timeWaitTcp,
        ssSummary: connStats.rawSummary
          .split("\n")
          .map((l) => l.trim())
          .filter(Boolean)
          .slice(0, 12),
      };

      socket.emit("network:action:netstatPorts", {
        success: true,
        data: ports,
        summary,
        firewall: firewallInfo,
        commandUsed,
      });
    } catch (error) {
      socket.emit("network:action:netstatPorts", {
        error: error instanceof Error ? error.message : "Unknown error",
      });
    }
  });

  // --- Firewall rule management (allow / deny / delete public ports) ---

  async function runFwCmd(command: string, sudoPassword?: string) {
    return runElevated(client, command, sudoPassword, {
      suggestSudoOnFail: (cmd) => /ufw|firewall-cmd|iptables/i.test(cmd),
    });
  }

  async function detectFirewallEngine(): Promise<
    "ufw" | "firewalld" | "iptables" | null
  > {
    const { stdout: ufw } = await client.executeCommand(
      "command -v ufw >/dev/null && echo ufw || true"
    );
    if (ufw.trim() === "ufw") return "ufw";
    const { stdout: fwd } = await client.executeCommand(
      "command -v firewall-cmd >/dev/null && echo firewalld || true"
    );
    if (fwd.trim() === "firewalld") return "firewalld";
    const { stdout: ipt } = await client.executeCommand(
      "command -v iptables >/dev/null && echo iptables || true"
    );
    if (ipt.trim() === "iptables") return "iptables";
    return null;
  }

  function buildFirewallRuleCmd(
    engine: "ufw" | "firewalld" | "iptables",
    op: "allow" | "deny" | "delete",
    port: number,
    protocol: "tcp" | "udp"
  ): string | null {
    if (engine === "ufw") {
      if (op === "allow") return `ufw allow ${port}/${protocol}`;
      if (op === "deny") return `ufw deny ${port}/${protocol}`;
      // Prefer deleting both allow and deny variants
      return `ufw --force delete allow ${port}/${protocol}; ufw --force delete deny ${port}/${protocol}`;
    }
    if (engine === "firewalld") {
      if (op === "allow") {
        return `firewall-cmd --permanent --add-port=${port}/${protocol} && firewall-cmd --reload`;
      }
      if (op === "deny") {
        // firewalld has no simple "deny port"; remove allow + add rich reject
        return `firewall-cmd --permanent --remove-port=${port}/${protocol}; firewall-cmd --permanent --add-rich-rule='rule family="ipv4" port port="${port}" protocol="${protocol}" reject'; firewall-cmd --reload`;
      }
      return `firewall-cmd --permanent --remove-port=${port}/${protocol}; firewall-cmd --permanent --remove-rich-rule='rule family="ipv4" port port="${port}" protocol="${protocol}" reject' 2>/dev/null; firewall-cmd --reload`;
    }
    // iptables
    if (op === "allow") {
      return `iptables -C INPUT -p ${protocol} --dport ${port} -j ACCEPT 2>/dev/null || iptables -I INPUT -p ${protocol} --dport ${port} -j ACCEPT`;
    }
    if (op === "deny") {
      return `iptables -C INPUT -p ${protocol} --dport ${port} -j DROP 2>/dev/null || iptables -I INPUT -p ${protocol} --dport ${port} -j DROP`;
    }
    return `iptables -D INPUT -p ${protocol} --dport ${port} -j ACCEPT 2>/dev/null; iptables -D INPUT -p ${protocol} --dport ${port} -j DROP 2>/dev/null; true`;
  }

  socket.on(
    "network:action:firewall:rule",
    async (
      data: {
        action?: "allow" | "deny" | "delete";
        port?: number | string;
        protocol?: "tcp" | "udp";
      } & SudoPayload
    ) => {
      const event = "network:action:firewall:rule";
      try {
        const op = data?.action;
        const protocol = data?.protocol === "udp" ? "udp" : "tcp";
        const port = Number(data?.port);
        if (!op || !["allow", "deny", "delete"].includes(op)) {
          socket.emit(event, {
            success: false,
            error: "action must be allow, deny, or delete",
          });
          return;
        }
        if (!Number.isInteger(port) || port < 1 || port > 65535) {
          socket.emit(event, {
            success: false,
            error: "Valid port (1-65535) is required",
          });
          return;
        }

        const engine = await detectFirewallEngine();
        if (!engine) {
          socket.emit(event, {
            success: false,
            error:
              "No supported firewall found (need ufw, firewalld, or iptables)",
          });
          return;
        }

        const cmd = buildFirewallRuleCmd(engine, op, port, protocol);
        if (!cmd) {
          socket.emit(event, { success: false, error: "Unable to build rule" });
          return;
        }

        const result = await runFwCmd(cmd, data?.sudoPassword);
        if (result.needsSudo && !data?.sudoPassword) {
          socket.emit(event, {
            success: false,
            needsSudo: true,
            error:
              result.stderr.trim() ||
              "Permission denied — sudo required to change firewall rules",
          });
          return;
        }

        // Refresh firewall snapshot after change
        const firewall = await getFirewallInfo(client);
        socket.emit(event, {
          success: result.exitCode === 0,
          needsSudo: result.needsSudo,
          error:
            result.exitCode === 0
              ? undefined
              : result.stderr.trim() ||
                result.stdout.trim() ||
                `Failed to ${op} port ${port}/${protocol}`,
          data: {
            engine,
            action: op,
            port,
            protocol,
            firewall,
            output: (result.stdout || result.stderr || "").trim().slice(0, 2000),
          },
        });
      } catch (error) {
        socket.emit(event, {
          success: false,
          needsSudo: isPermissionError(
            error instanceof Error ? error.message : String(error)
          ),
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }
  );

  socket.on(
    "network:action:firewall:enable",
    async (data: SudoPayload & { ensureSsh?: boolean }) => {
      const event = "network:action:firewall:enable";
      try {
        const engine = await detectFirewallEngine();
        if (engine !== "ufw") {
          socket.emit(event, {
            success: false,
            error: "Enable is currently supported for UFW only",
          });
          return;
        }
        // Always allow SSH before enabling to reduce lockout risk
        const cmd =
          data?.ensureSsh === false
            ? "ufw --force enable"
            : "ufw allow OpenSSH; ufw allow 22/tcp; ufw --force enable";
        const result = await runFwCmd(cmd, data?.sudoPassword);
        if (result.needsSudo && !data?.sudoPassword) {
          socket.emit(event, {
            success: false,
            needsSudo: true,
            error: "Permission denied — sudo required to enable firewall",
          });
          return;
        }
        const firewall = await getFirewallInfo(client);
        socket.emit(event, {
          success: result.exitCode === 0,
          needsSudo: result.needsSudo,
          error:
            result.exitCode === 0
              ? undefined
              : result.stderr.trim() || "Failed to enable UFW",
          data: { firewall, output: result.stdout.trim() },
        });
      } catch (error) {
        socket.emit(event, {
          success: false,
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }
  );
  
  socket.on(
    "network:action:ssl",
    async (data?: { sudoPassword?: string }) => {
      try {
        const runCmd = async (command: string) => {
          const result = await runFwCmd(command, data?.sudoPassword);
          return result;
        };
        // Probe if /etc/letsencrypt needs sudo
        const probe = await client.executeCommand(
          "test -r /etc/letsencrypt/live 2>/dev/null || test -r /etc/nginx 2>/dev/null; ls /etc/letsencrypt/live >/dev/null 2>&1; echo $?"
        );
        if (
          !data?.sudoPassword &&
          /permission denied/i.test(probe.stderr) &&
          isPermissionError(probe.stderr)
        ) {
          socket.emit("network:action:ssl", {
            success: false,
            needsSudo: true,
            error: "Permission denied reading certificate paths — sudo required",
          });
          return;
        }

        const sslInfo = await scanSslCertificates(client, runCmd);
        socket.emit("network:action:ssl", {
          success: true,
          data: sslInfo,
        });
      } catch (error) {
        socket.emit("network:action:ssl", {
          success: false,
          error: errorMessage(error),
        });
      }
    }
  );

  socket.on(
    "network:action:ssl:renew",
    async (data?: {
      lineage?: string;
      dryRun?: boolean;
      sudoPassword?: string;
    }) => {
      const event = "network:action:ssl:renew";
      try {
        const tools = await detectSslTools(client);
        if (!tools.certbot) {
          socket.emit(event, {
            success: false,
            error: "Certbot is not installed on this host",
          });
          return;
        }
        const parts = ["certbot", "renew", "--non-interactive"];
        if (data?.lineage) parts.push("--cert-name", shellQuote(data.lineage));
        if (data?.dryRun) parts.push("--dry-run");
        const result = await runFwCmd(parts.join(" "), data?.sudoPassword);
        if (result.needsSudo && !data?.sudoPassword) {
          socket.emit(event, {
            success: false,
            needsSudo: true,
            error: "Permission denied — sudo required to renew certificates",
          });
          return;
        }
        socket.emit(event, {
          success: result.exitCode === 0,
          needsSudo: result.needsSudo,
          error:
            result.exitCode === 0
              ? undefined
              : result.stderr.trim() ||
                result.stdout.trim() ||
                "Certbot renew failed",
          data: {
            output: `${result.stdout}\n${result.stderr}`.trim(),
          },
        });
      } catch (error) {
        socket.emit(event, {
          success: false,
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }
  );

  socket.on(
    "network:action:ssl:issue",
    async (data?: {
      domains?: string[];
      email?: string;
      method?: "nginx" | "standalone" | "webroot";
      webroot?: string;
      sudoPassword?: string;
    }) => {
      const event = "network:action:ssl:issue";
      try {
        const domains = (data?.domains || [])
          .map((d) => d.trim().toLowerCase())
          .filter(Boolean);
        if (domains.length === 0) {
          socket.emit(event, {
            success: false,
            error: "At least one domain is required",
          });
          return;
        }
        if (domains.some((d) => !/^[a-z0-9.*-]+$/i.test(d))) {
          socket.emit(event, {
            success: false,
            error: "Invalid domain name",
          });
          return;
        }
        const tools = await detectSslTools(client);
        if (!tools.certbot) {
          socket.emit(event, {
            success: false,
            error: "Certbot is not installed on this host",
          });
          return;
        }

        const method = data?.method || "nginx";
        const parts = [
          "certbot",
          "certonly",
          "--non-interactive",
          "--agree-tos",
        ];
        if (data?.email) {
          parts.push("--email", shellQuote(data.email));
        } else {
          parts.push("--register-unsafely-without-email");
        }
        if (method === "nginx") parts.push("--nginx");
        else if (method === "standalone") parts.push("--standalone");
        else {
          const webroot = data?.webroot || "/var/www/html";
          parts.push("--webroot", "-w", shellQuote(webroot));
        }
        for (const d of domains) {
          parts.push("-d", shellQuote(d));
        }

        const result = await runFwCmd(parts.join(" "), data?.sudoPassword);
        if (result.needsSudo && !data?.sudoPassword) {
          socket.emit(event, {
            success: false,
            needsSudo: true,
            error: "Permission denied — sudo required to issue certificates",
          });
          return;
        }
        socket.emit(event, {
          success: result.exitCode === 0,
          needsSudo: result.needsSudo,
          error:
            result.exitCode === 0
              ? undefined
              : result.stderr.trim() ||
                result.stdout.trim() ||
                "Certbot issue failed",
          data: {
            output: `${result.stdout}\n${result.stderr}`.trim(),
            domains,
          },
        });
      } catch (error) {
        socket.emit(event, {
          success: false,
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }
  );

  socket.on(
    "network:action:ssl:selfsigned",
    async (data?: {
      commonName?: string;
      days?: number;
      keySize?: number;
      outDir?: string;
      sudoPassword?: string;
    }) => {
      const event = "network:action:ssl:selfsigned";
      try {
        const cn = (data?.commonName || "localhost").trim();
        if (!/^[a-zA-Z0-9.*_-]+$/.test(cn)) {
          socket.emit(event, {
            success: false,
            error: "Invalid common name",
          });
          return;
        }
        const days = Math.min(Math.max(data?.days || 365, 1), 3650);
        const keySize = data?.keySize === 4096 ? 4096 : 2048;
        const outDir = (data?.outDir || "/etc/ssl/local").replace(/\/+$/, "");
        if (!/^\/[a-zA-Z0-9._/-]+$/.test(outDir)) {
          socket.emit(event, {
            success: false,
            error: "Invalid output directory",
          });
          return;
        }
        const certPath = `${outDir}/server.crt`;
        const keyPath = `${outDir}/server.key`;
        const cmd = [
          `mkdir -p ${shellQuote(outDir)}`,
          `openssl req -x509 -nodes -newkey rsa:${keySize}`,
          `-keyout ${shellQuote(keyPath)}`,
          `-out ${shellQuote(certPath)}`,
          `-days ${days}`,
          `-subj ${shellQuote(`/CN=${cn}`)}`,
        ].join(" ");

        const result = await runFwCmd(cmd, data?.sudoPassword);
        if (result.needsSudo && !data?.sudoPassword) {
          socket.emit(event, {
            success: false,
            needsSudo: true,
            error: "Permission denied — sudo required to write certificates",
          });
          return;
        }
        socket.emit(event, {
          success: result.exitCode === 0,
          needsSudo: result.needsSudo,
          error:
            result.exitCode === 0
              ? undefined
              : result.stderr.trim() ||
                result.stdout.trim() ||
                "Failed to generate self-signed certificate",
          data: {
            certPath,
            keyPath,
            commonName: cn,
            days,
            output: `${result.stdout}\n${result.stderr}`.trim(),
          },
        });
      } catch (error) {
        socket.emit(event, {
          success: false,
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }
  );
}
