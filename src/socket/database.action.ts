import { Socket } from "socket.io";
import { SSHClient } from "../ssh/client";

export type DatabaseServiceStatus =
  | "running"
  | "stopped"
  | "available"
  | "unknown";

export interface DatabaseEngineInfo {
  id: string;
  name: string;
  installed: boolean;
  status: DatabaseServiceStatus;
  version?: string;
  enabled?: string;
  port?: number;
  serviceUnit?: string;
  docker?: boolean;
  controllable?: boolean;
  error?: string;
}

export interface DatabaseOverview {
  engines: DatabaseEngineInfo[];
  installedCount: number;
  error?: string;
}

interface EngineDef {
  id: string;
  name: string;
  /** Markers printed by the batch probe, e.g. BIN_psql= */
  markers: string[];
  versionMarker?: string;
  units?: string[];
  port?: number;
  dockerImages?: string[];
  embedded?: boolean;
  processPattern?: string;
}

/**
 * Keep detection simple: one login-shell batch command prints KEY=value
 * lines that we parse. Matches the web terminal environment (bash -lc).
 */
const ENGINE_CATALOG: EngineDef[] = [
  {
    id: "postgresql",
    name: "PostgreSQL",
    markers: ["BIN_psql", "BIN_postgres", "BIN_pg_lsclusters", "DIR_postgresql", "PKG_postgresql", "UNIT_postgresql", "PORT_5432", "CLUSTER_postgresql"],
    versionMarker: "VER_postgresql",
    units: ["postgresql"],
    port: 5432,
    dockerImages: ["postgres", "postgresql", "bitnami/postgresql"],
    processPattern: "postgres",
  },
  {
    id: "mysql",
    name: "MySQL",
    markers: ["BIN_mysqld", "PKG_mysql", "UNIT_mysql", "PORT_3306"],
    versionMarker: "VER_mysql",
    units: ["mysqld", "mysql"],
    port: 3306,
    dockerImages: ["mysql", "mysql/mysql-server", "bitnami/mysql"],
    processPattern: "mysqld",
  },
  {
    id: "mariadb",
    name: "MariaDB",
    markers: ["BIN_mariadbd", "BIN_mariadb", "PKG_mariadb", "UNIT_mariadb", "PORT_3306"],
    versionMarker: "VER_mariadb",
    units: ["mariadb"],
    port: 3306,
    dockerImages: ["mariadb", "bitnami/mariadb"],
    processPattern: "mariadbd",
  },
  {
    id: "redis",
    name: "Redis",
    markers: ["BIN_redis_server", "PKG_redis", "UNIT_redis", "PORT_6379"],
    versionMarker: "VER_redis",
    units: ["redis-server", "redis"],
    port: 6379,
    dockerImages: ["redis", "bitnami/redis"],
    processPattern: "redis-server",
  },
  {
    id: "mongodb",
    name: "MongoDB",
    markers: ["BIN_mongod", "PKG_mongodb", "UNIT_mongod", "PORT_27017"],
    versionMarker: "VER_mongodb",
    units: ["mongod", "mongodb"],
    port: 27017,
    dockerImages: ["mongo", "mongodb"],
    processPattern: "mongod",
  },
  {
    id: "sqlite",
    name: "SQLite",
    markers: ["BIN_sqlite3", "PKG_sqlite"],
    versionMarker: "VER_sqlite",
    embedded: true,
  },
  {
    id: "memcached",
    name: "Memcached",
    markers: ["BIN_memcached", "PKG_memcached", "UNIT_memcached", "PORT_11211"],
    versionMarker: "VER_memcached",
    units: ["memcached"],
    port: 11211,
    processPattern: "memcached",
    dockerImages: ["memcached"],
  },
  {
    id: "elasticsearch",
    name: "Elasticsearch",
    markers: ["BIN_elasticsearch", "PKG_elasticsearch", "UNIT_elasticsearch", "PORT_9200"],
    versionMarker: "VER_elasticsearch",
    units: ["elasticsearch"],
    port: 9200,
    processPattern: "elasticsearch",
    dockerImages: ["elasticsearch"],
  },
  {
    id: "opensearch",
    name: "OpenSearch",
    markers: ["BIN_opensearch", "PKG_opensearch", "UNIT_opensearch", "PORT_9200"],
    units: ["opensearch"],
    port: 9200,
    processPattern: "opensearch",
    dockerImages: ["opensearchproject/opensearch"],
  },
  {
    id: "couchdb",
    name: "CouchDB",
    markers: ["BIN_couchdb", "PKG_couchdb", "UNIT_couchdb", "PORT_5984"],
    units: ["couchdb"],
    port: 5984,
    processPattern: "couchdb",
    dockerImages: ["couchdb"],
  },
  {
    id: "cassandra",
    name: "Apache Cassandra",
    markers: ["BIN_cassandra", "BIN_nodetool", "PKG_cassandra", "UNIT_cassandra", "PORT_9042"],
    units: ["cassandra"],
    port: 9042,
    processPattern: "cassandra",
    dockerImages: ["cassandra"],
  },
  {
    id: "neo4j",
    name: "Neo4j",
    markers: ["BIN_neo4j", "PKG_neo4j", "UNIT_neo4j", "PORT_7687"],
    units: ["neo4j"],
    port: 7687,
    processPattern: "neo4j",
    dockerImages: ["neo4j"],
  },
  {
    id: "influxdb",
    name: "InfluxDB",
    markers: ["BIN_influxd", "PKG_influxdb", "UNIT_influxdb", "PORT_8086"],
    units: ["influxdb", "influxdb2"],
    port: 8086,
    processPattern: "influxd",
    dockerImages: ["influxdb"],
  },
  {
    id: "clickhouse",
    name: "ClickHouse",
    markers: ["BIN_clickhouse", "PKG_clickhouse", "UNIT_clickhouse", "PORT_8123"],
    units: ["clickhouse-server"],
    port: 8123,
    processPattern: "clickhouse",
    dockerImages: ["clickhouse"],
  },
  {
    id: "mssql",
    name: "Microsoft SQL Server",
    markers: ["BIN_sqlservr", "PKG_mssql", "UNIT_mssql", "PORT_1433"],
    units: ["mssql-server"],
    port: 1433,
    processPattern: "sqlservr",
    dockerImages: ["mssql", "mcr.microsoft.com/mssql"],
  },
  {
    id: "oracle",
    name: "Oracle Database",
    markers: ["BIN_sqlplus", "DIR_oracle", "UNIT_oracle", "PORT_1521"],
    units: ["oracle-xe", "oracle-database"],
    port: 1521,
    processPattern: "tnslsnr|oracle",
    dockerImages: ["oracle", "gvenzl/oracle"],
  },
  {
    id: "cockroachdb",
    name: "CockroachDB",
    markers: ["BIN_cockroach", "PKG_cockroach", "UNIT_cockroach", "PORT_26257"],
    units: ["cockroach", "cockroachdb"],
    port: 26257,
    processPattern: "cockroach",
    dockerImages: ["cockroachdb/cockroach"],
  },
  {
    id: "valkey",
    name: "Valkey",
    markers: ["BIN_valkey_server", "PKG_valkey", "UNIT_valkey", "PORT_6379"],
    units: ["valkey", "valkey-server"],
    port: 6379,
    processPattern: "valkey-server",
    dockerImages: ["valkey"],
  },
  {
    id: "keydb",
    name: "KeyDB",
    markers: ["BIN_keydb_server", "PKG_keydb", "UNIT_keydb", "PORT_6379"],
    units: ["keydb", "keydb-server"],
    port: 6379,
    processPattern: "keydb-server",
    dockerImages: ["eqalpha/keydb", "keydb"],
  },
  {
    id: "dragonfly",
    name: "Dragonfly",
    markers: ["BIN_dragonfly", "UNIT_dragonfly", "PORT_6379"],
    units: ["dragonfly"],
    port: 6379,
    processPattern: "dragonfly",
    dockerImages: ["dragonfly"],
  },
  {
    id: "etcd",
    name: "etcd",
    markers: ["BIN_etcd", "PKG_etcd", "UNIT_etcd", "PORT_2379"],
    units: ["etcd"],
    port: 2379,
    processPattern: "etcd",
    dockerImages: ["etcd", "quay.io/coreos/etcd"],
  },
  {
    id: "scylladb",
    name: "ScyllaDB",
    markers: ["BIN_scylla", "PKG_scylla", "UNIT_scylla", "PORT_9042"],
    units: ["scylla-server", "scylla"],
    port: 9042,
    processPattern: "scylla",
    dockerImages: ["scylladb/scylla"],
  },
  {
    id: "arangodb",
    name: "ArangoDB",
    markers: ["BIN_arangod", "PKG_arangodb", "UNIT_arangodb", "PORT_8529"],
    units: ["arangodb3", "arangodb"],
    port: 8529,
    processPattern: "arangod",
    dockerImages: ["arangodb"],
  },
  {
    id: "rethinkdb",
    name: "RethinkDB",
    markers: ["BIN_rethinkdb", "PKG_rethinkdb", "UNIT_rethinkdb", "PORT_28015"],
    units: ["rethinkdb"],
    port: 28015,
    processPattern: "rethinkdb",
    dockerImages: ["rethinkdb"],
  },
  {
    id: "firebird",
    name: "Firebird",
    markers: ["BIN_isql_fb", "PKG_firebird", "UNIT_firebird", "PORT_3050"],
    units: ["firebird3.0", "firebird4.0", "firebird"],
    port: 3050,
    processPattern: "firebird|fbguard",
    dockerImages: ["firebirdsql"],
  },
  {
    id: "duckdb",
    name: "DuckDB",
    markers: ["BIN_duckdb", "PKG_duckdb"],
    versionMarker: "VER_duckdb",
    embedded: true,
  },
  {
    id: "surrealdb",
    name: "SurrealDB",
    markers: ["BIN_surreal", "UNIT_surreal", "PORT_8000"],
    units: ["surrealdb", "surreal"],
    port: 8000,
    processPattern: "surreal",
    dockerImages: ["surrealdb/surrealdb"],
  },
  {
    id: "tidb",
    name: "TiDB",
    markers: ["BIN_tidb", "UNIT_tidb", "PORT_4000"],
    units: ["tidb"],
    port: 4000,
    processPattern: "tidb-server",
    dockerImages: ["pingcap/tidb"],
  },
];

async function run(
  client: SSHClient,
  command: string,
  timeoutMs = 20000,
): Promise<{ stdout: string; exitCode: number; stderr: string }> {
  try {
    const result = await Promise.race([
      client.executeCommand(command),
      new Promise<never>((_, reject) =>
        setTimeout(
          () => reject(new Error(`SSH command timed out after ${timeoutMs}ms`)),
          timeoutMs,
        ),
      ),
    ]);
    const scrub = (s: string) => s.replace(/\r/g, "").trim();
    return {
      stdout: scrub(result.stdout),
      stderr: scrub(result.stderr),
      exitCode: result.exitCode,
    };
  } catch (error) {
    return { stdout: "", stderr: String(error), exitCode: -1 };
  }
}

async function runSudo(
  client: SSHClient,
  command: string,
): Promise<{ stdout: string; exitCode: number }> {
  const password = client.getPassword();
  if (password) {
    try {
      const res = await client.executeSudoCommand(command, password);
      return {
        stdout: res.stdout.replace(/\r/g, "").trim(),
        exitCode: res.exitCode,
      };
    } catch {
      // fall through
    }
  }
  return run(client, `sudo -n ${command}`);
}

function firstLine(text: string): string {
  return text.split("\n").map((l) => l.trim()).find(Boolean) || "";
}

function cleanVersion(raw: string, name: string): string {
  const line = firstLine(raw);
  if (!line) return "";
  const semver = line.match(/\b(\d+\.\d+(?:\.\d+)?(?:[-+][\w.]+)?)\b/);
  if (semver?.[1] && !/^(127\.0\.0|0\.0\.0)/.test(semver[1])) {
    return `${name} ${semver[1]}`;
  }
  return line.slice(0, 120);
}

function shLogin(script: string): string {
  const clean = script.replace(/\r/g, "").replace(/^\n+/, "");
  const b64 = Buffer.from(clean, "utf8").toString("base64");
  // Base64 avoids bash eating JSON "\n" escapes inside double quotes (\\n → n)
  return `bash -lc ${JSON.stringify(`echo ${b64} | base64 -d | bash`)}`;
}

function parseProbe(stdout: string): Record<string, string> {
  const map: Record<string, string> = {};
  for (const line of stdout.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed || !trimmed.includes("=")) continue;
    const idx = trimmed.indexOf("=");
    const key = trimmed.slice(0, idx);
    const val = trimmed.slice(idx + 1).trim();
    if (key && val && map[key] === undefined) map[key] = val;
  }
  return map;
}

function normalizeStatus(raw?: string): DatabaseServiceStatus {
  const s = (raw || "").toLowerCase();
  if (s === "active" || s === "running" || s === "online" || s.includes("running")) {
    return "running";
  }
  if (
    s === "inactive" ||
    s === "dead" ||
    s === "failed" ||
    s === "stopped" ||
    s === "down"
  ) {
    return "stopped";
  }
  if (s === "available") return "available";
  if (s.includes("exited")) return "unknown";
  return "unknown";
}

/** One login-shell command — same PATH as the web terminal. */
async function batchProbe(client: SSHClient): Promise<Record<string, string>> {
  // Lean probe: bins + ports + running units + targeted status.
  // Avoids dpkg/rpm and systemctl list-unit-files (main latency sources).
  const script = `
set +e
bin() { command -v "$1" 2>/dev/null; }

# --- binaries ---
p=$(bin psql); [ -n "$p" ] && echo BIN_psql=$p
p=$(bin postgres); [ -n "$p" ] && echo BIN_postgres=$p
p=$(bin pg_lsclusters); [ -n "$p" ] && echo BIN_pg_lsclusters=$p
[ -z "$(bin psql)" ] && for b in /usr/lib/postgresql/*/bin/psql; do [ -x "$b" ] && echo BIN_psql=$b && break; done
p=$(bin mysqld); [ -n "$p" ] && echo BIN_mysqld=$p
p=$(bin mysql); [ -n "$p" ] && echo BIN_mysql=$p
p=$(bin mariadbd); [ -n "$p" ] && echo BIN_mariadbd=$p
p=$(bin mariadb); [ -n "$p" ] && echo BIN_mariadb=$p
p=$(bin redis-server); [ -n "$p" ] && echo BIN_redis_server=$p
p=$(bin mongod); [ -n "$p" ] && echo BIN_mongod=$p
p=$(bin sqlite3); [ -n "$p" ] && echo BIN_sqlite3=$p
p=$(bin memcached); [ -n "$p" ] && echo BIN_memcached=$p
p=$(bin elasticsearch); [ -n "$p" ] && echo BIN_elasticsearch=$p
p=$(bin opensearch); [ -n "$p" ] && echo BIN_opensearch=$p
p=$(bin couchdb); [ -n "$p" ] && echo BIN_couchdb=$p
p=$(bin cassandra); [ -n "$p" ] && echo BIN_cassandra=$p
p=$(bin nodetool); [ -n "$p" ] && echo BIN_nodetool=$p
p=$(bin neo4j); [ -n "$p" ] && echo BIN_neo4j=$p
p=$(bin influxd); [ -n "$p" ] && echo BIN_influxd=$p
p=$(bin clickhouse-server); [ -n "$p" ] && echo BIN_clickhouse=$p
[ -z "$p" ] && p=$(bin clickhouse) && [ -n "$p" ] && echo BIN_clickhouse=$p
p=$(bin sqlservr); [ -n "$p" ] && echo BIN_sqlservr=$p
[ -x /opt/mssql/bin/sqlservr ] && echo BIN_sqlservr=/opt/mssql/bin/sqlservr
p=$(bin sqlplus); [ -n "$p" ] && echo BIN_sqlplus=$p
p=$(bin cockroach); [ -n "$p" ] && echo BIN_cockroach=$p
p=$(bin valkey-server); [ -n "$p" ] && echo BIN_valkey_server=$p
p=$(bin keydb-server); [ -n "$p" ] && echo BIN_keydb_server=$p
p=$(bin dragonfly); [ -n "$p" ] && echo BIN_dragonfly=$p
p=$(bin etcd); [ -n "$p" ] && echo BIN_etcd=$p
p=$(bin scylla); [ -n "$p" ] && echo BIN_scylla=$p
p=$(bin arangod); [ -n "$p" ] && echo BIN_arangod=$p
p=$(bin rethinkdb); [ -n "$p" ] && echo BIN_rethinkdb=$p
p=$(bin isql-fb); [ -n "$p" ] && echo BIN_isql_fb=$p
p=$(bin duckdb); [ -n "$p" ] && echo BIN_duckdb=$p
p=$(bin surreal); [ -n "$p" ] && echo BIN_surreal=$p
p=$(bin tidb-server); [ -n "$p" ] && echo BIN_tidb=$p

# --- versions (only for found binaries) ---
command -v psql >/dev/null 2>&1 && echo VER_postgresql=$(psql --version 2>/dev/null | head -1)
command -v mysqld >/dev/null 2>&1 && echo VER_mysql=$(mysqld --version 2>/dev/null | head -1)
command -v mariadbd >/dev/null 2>&1 && echo VER_mariadb=$(mariadbd --version 2>/dev/null | head -1)
command -v mariadb >/dev/null 2>&1 && echo VER_mariadb=$(mariadb --version 2>/dev/null | head -1)
command -v mysql >/dev/null 2>&1 && echo VER_mysql_cli=$(mysql --version 2>/dev/null | head -1)
command -v redis-server >/dev/null 2>&1 && echo VER_redis=$(redis-server --version 2>/dev/null | head -1)
command -v mongod >/dev/null 2>&1 && echo VER_mongodb=$(mongod --version 2>/dev/null | head -1)
command -v sqlite3 >/dev/null 2>&1 && echo VER_sqlite=$(sqlite3 --version 2>/dev/null | head -1)
command -v duckdb >/dev/null 2>&1 && echo VER_duckdb=$(duckdb --version 2>/dev/null | head -1)

# --- dirs (cheap existence checks) ---
{ [ -d /etc/postgresql ] || [ -d /var/lib/postgresql ] || [ -d /usr/lib/postgresql ]; } && echo DIR_postgresql=1
[ -d /opt/oracle ] && echo DIR_oracle=/opt/oracle

# --- ports (one ss + one awk) ---
ss -tlnH 2>/dev/null | awk '
  /:5432([[:space:]]|$)/ {print "PORT_5432=1"}
  /:3306([[:space:]]|$)/ {print "PORT_3306=1"}
  /:6379([[:space:]]|$)/ {print "PORT_6379=1"}
  /:27017([[:space:]]|$)/ {print "PORT_27017=1"}
  /:11211([[:space:]]|$)/ {print "PORT_11211=1"}
  /:9200([[:space:]]|$)/ {print "PORT_9200=1"}
  /:5984([[:space:]]|$)/ {print "PORT_5984=1"}
  /:9042([[:space:]]|$)/ {print "PORT_9042=1"}
  /:7687([[:space:]]|$)/ {print "PORT_7687=1"}
  /:8086([[:space:]]|$)/ {print "PORT_8086=1"}
  /:8123([[:space:]]|$)/ {print "PORT_8123=1"}
  /:1433([[:space:]]|$)/ {print "PORT_1433=1"}
  /:1521([[:space:]]|$)/ {print "PORT_1521=1"}
  /:26257([[:space:]]|$)/ {print "PORT_26257=1"}
  /:2379([[:space:]]|$)/ {print "PORT_2379=1"}
  /:8529([[:space:]]|$)/ {print "PORT_8529=1"}
  /:28015([[:space:]]|$)/ {print "PORT_28015=1"}
  /:3050([[:space:]]|$)/ {print "PORT_3050=1"}
  /:8000([[:space:]]|$)/ {print "PORT_8000=1"}
  /:4000([[:space:]]|$)/ {print "PORT_4000=1"}
'

# --- running units (one list) ---
runu=$(timeout 3 systemctl list-units --type=service --state=running --no-legend 2>/dev/null || true)

# Postgres cluster first (concrete instance; first-wins in parser)
if command -v pg_lsclusters >/dev/null 2>&1; then
  line=$(timeout 3 pg_lsclusters --no-header 2>/dev/null | head -1)
  if [ -n "$line" ]; then
    echo "CLUSTER_postgresql=$line"
    set -- $line
    ver=$1; cl=$2; st=$4
    if [ -n "$ver" ] && [ -n "$cl" ]; then
      echo "UNIT_postgresql=postgresql@\${ver}-\${cl}.service"
      case "$st" in
        online) echo ACTIVE_postgresql=active ;;
        down) echo ACTIVE_postgresql=inactive ;;
      esac
    fi
  fi
fi

echo "$runu" | awk '
  /^postgresql@/ || /^postgresql\\.service/ {
    print "UNIT_postgresql="$1; print "ACTIVE_postgresql=active"; next
  }
  /^mariadb\\.service/ { print "UNIT_mariadb="$1; print "ACTIVE_mariadb=active"; next }
  /^mysqld\\.service/ || /^mysql\\.service/ { print "UNIT_mysql="$1; print "ACTIVE_mysql=active"; next }
  /^redis-server\\.service/ || /^redis\\.service/ { print "UNIT_redis="$1; print "ACTIVE_redis=active"; next }
  /^mongod/ { print "UNIT_mongod="$1; print "ACTIVE_mongod=active"; next }
  /^memcached/ { print "UNIT_memcached="$1; print "ACTIVE_memcached=active"; next }
  /^elasticsearch/ { print "UNIT_elasticsearch="$1; print "ACTIVE_elasticsearch=active"; next }
  /^opensearch/ { print "UNIT_opensearch="$1; print "ACTIVE_opensearch=active"; next }
  /^couchdb/ { print "UNIT_couchdb="$1; print "ACTIVE_couchdb=active"; next }
  /^cassandra/ { print "UNIT_cassandra="$1; print "ACTIVE_cassandra=active"; next }
  /^neo4j/ { print "UNIT_neo4j="$1; print "ACTIVE_neo4j=active"; next }
  /^influxdb/ { print "UNIT_influxdb="$1; print "ACTIVE_influxdb=active"; next }
  /^clickhouse/ { print "UNIT_clickhouse="$1; print "ACTIVE_clickhouse=active"; next }
  /^mssql/ { print "UNIT_mssql="$1; print "ACTIVE_mssql=active"; next }
  /^cockroach/ { print "UNIT_cockroach="$1; print "ACTIVE_cockroach=active"; next }
  /^valkey/ { print "UNIT_valkey="$1; print "ACTIVE_valkey=active"; next }
  /^keydb/ { print "UNIT_keydb="$1; print "ACTIVE_keydb=active"; next }
  /^dragonfly/ { print "UNIT_dragonfly="$1; print "ACTIVE_dragonfly=active"; next }
  /^etcd/ { print "UNIT_etcd="$1; print "ACTIVE_etcd=active"; next }
  /^scylla/ { print "UNIT_scylla="$1; print "ACTIVE_scylla=active"; next }
  /^arangodb/ { print "UNIT_arangodb="$1; print "ACTIVE_arangodb=active"; next }
  /^rethinkdb/ { print "UNIT_rethinkdb="$1; print "ACTIVE_rethinkdb=active"; next }
  /^firebird/ { print "UNIT_firebird="$1; print "ACTIVE_firebird=active"; next }
  /^surreal/ { print "UNIT_surreal="$1; print "ACTIVE_surreal=active"; next }
  /^tidb/ { print "UNIT_tidb="$1; print "ACTIVE_tidb=active"; next }
  /^oracle/ { print "UNIT_oracle="$1; print "ACTIVE_oracle=active"; next }
'

# Stopped-but-installed: systemctl show only for detected engines not already running
try_svc() {
  key="$1"; shift
  for name in "$@"; do
    case "$name" in *.service) u="$name" ;; *) u="$name.service" ;; esac
    load=$(timeout 2 systemctl show -p LoadState --value "$u" 2>/dev/null || true)
    [ "$load" = "loaded" ] || continue
    id=$(timeout 2 systemctl show -p Id --value "$u" 2>/dev/null || echo "$u")
    echo "UNIT_\${key}=$id"
    echo "ACTIVE_\${key}=$(timeout 2 systemctl is-active "$id" 2>/dev/null || true)"
    return 0
  done
  return 0
}
has_run() { echo "$runu" | grep -qE "$1"; }

if ! has_run '^(postgresql@|postgresql\\.service)'; then
  if command -v psql >/dev/null 2>&1 || [ -d /usr/lib/postgresql ]; then
    try_svc postgresql postgresql
  fi
fi
if ! has_run '^mariadb\\.service'; then
  if command -v mariadbd >/dev/null 2>&1 || command -v mariadb >/dev/null 2>&1; then
    try_svc mariadb mariadb
  fi
fi
if ! has_run '^(mysqld|mysql)\\.service' && command -v mysqld >/dev/null 2>&1; then
  try_svc mysql mysqld mysql
fi
if ! has_run '^(redis-server|redis)\\.service' && command -v redis-server >/dev/null 2>&1; then
  try_svc redis redis-server redis
fi
if ! has_run '^mongod' && command -v mongod >/dev/null 2>&1; then try_svc mongod mongod mongodb; fi
if ! has_run '^memcached' && command -v memcached >/dev/null 2>&1; then try_svc memcached memcached; fi
if ! has_run '^elasticsearch' && command -v elasticsearch >/dev/null 2>&1; then try_svc elasticsearch elasticsearch; fi
if ! has_run '^opensearch' && command -v opensearch >/dev/null 2>&1; then try_svc opensearch opensearch; fi
if ! has_run '^couchdb' && command -v couchdb >/dev/null 2>&1; then try_svc couchdb couchdb; fi
if ! has_run '^cassandra'; then
  if command -v cassandra >/dev/null 2>&1 || command -v nodetool >/dev/null 2>&1; then
    try_svc cassandra cassandra
  fi
fi
if ! has_run '^neo4j' && command -v neo4j >/dev/null 2>&1; then try_svc neo4j neo4j; fi
if ! has_run '^influxdb' && command -v influxd >/dev/null 2>&1; then try_svc influxdb influxdb; fi
if ! has_run '^clickhouse'; then
  if command -v clickhouse-server >/dev/null 2>&1 || command -v clickhouse >/dev/null 2>&1; then
    try_svc clickhouse clickhouse-server clickhouse
  fi
fi
if ! has_run '^mssql'; then
  if command -v sqlservr >/dev/null 2>&1 || [ -x /opt/mssql/bin/sqlservr ]; then
    try_svc mssql mssql-server
  fi
fi
if ! has_run '^cockroach' && command -v cockroach >/dev/null 2>&1; then try_svc cockroach cockroach; fi
if ! has_run '^valkey' && command -v valkey-server >/dev/null 2>&1; then try_svc valkey valkey-server valkey; fi
if ! has_run '^keydb' && command -v keydb-server >/dev/null 2>&1; then try_svc keydb keydb-server; fi
if ! has_run '^dragonfly' && command -v dragonfly >/dev/null 2>&1; then try_svc dragonfly dragonfly; fi
if ! has_run '^etcd' && command -v etcd >/dev/null 2>&1; then try_svc etcd etcd; fi
if ! has_run '^scylla' && command -v scylla >/dev/null 2>&1; then try_svc scylla scylla-server scylla; fi
if ! has_run '^arangodb' && command -v arangod >/dev/null 2>&1; then try_svc arangodb arangodb; fi
if ! has_run '^rethinkdb' && command -v rethinkdb >/dev/null 2>&1; then try_svc rethinkdb rethinkdb; fi
if ! has_run '^firebird' && command -v isql-fb >/dev/null 2>&1; then try_svc firebird firebird; fi
if ! has_run '^surreal' && command -v surreal >/dev/null 2>&1; then try_svc surreal surreal; fi
if ! has_run '^tidb' && command -v tidb-server >/dev/null 2>&1; then try_svc tidb tidb-server; fi
if ! has_run '^oracle'; then
  if command -v sqlplus >/dev/null 2>&1 || [ -d /opt/oracle ]; then
    try_svc oracle oracle-xe oracle-database
  fi
fi

# --- docker (optional, short timeout) ---
if command -v docker >/dev/null 2>&1; then
  timeout 3 docker ps --format '{{.Image}} {{.Names}}' 2>/dev/null | head -20 | sed 's/^/DOCKER_PS=/'
fi

echo PROBE_OK=1
`.replace(/\r/g, "");

  const wrapped = shLogin(script);
  const res = await run(client, wrapped, 20000);
  const map = parseProbe(res.stdout);

  if (!map.PROBE_OK) {
    const fallback = await run(
      client,
      `command -v psql; psql --version 2>&1; command -v mariadb; command -v mariadbd; command -v mysql; command -v redis-server; ls /usr/lib/postgresql/*/bin/psql 2>/dev/null | head -1`,
      8000,
    );
    if (/psql|PostgreSQL/i.test(fallback.stdout)) {
      map.BIN_psql = "psql";
      const ver = fallback.stdout.split("\n").find((l) => /PostgreSQL/i.test(l));
      if (ver) map.VER_postgresql = ver.trim();
      map.PROBE_OK = "1";
    }
    if (/mariadb|mariadbd/i.test(fallback.stdout)) {
      map.BIN_mariadb = "mariadb";
      map.PROBE_OK = "1";
    }
    if (/redis-server/i.test(fallback.stdout)) {
      map.BIN_redis_server = "redis-server";
      map.PROBE_OK = "1";
    }
  }

  return map;
}

/** Map engine id → probe UNIT_/ACTIVE_ key suffix */
function probeSvcKey(def: EngineDef): string {
  const map: Record<string, string> = {
    mongodb: "mongod",
    cockroachdb: "cockroach",
    scylladb: "scylla",
    surrealdb: "surreal",
  };
  return map[def.id] || def.id;
}

function svcFromProbe(
  def: EngineDef,
  probe: Record<string, string>,
): { unit?: string; active?: string; enabled?: string } {
  if (def.embedded) return {};
  const key = probeSvcKey(def);
  const out: { unit?: string; active?: string; enabled?: string } = {};
  const unit = probe[`UNIT_${key}`];
  const active = probe[`ACTIVE_${key}`];
  const enabled = probe[`ENABLED_${key}`];
  if (unit) out.unit = unit;
  if (active) out.active = active;
  if (enabled && /^(enabled|disabled)$/i.test(enabled)) out.enabled = enabled;

  // pg_lsclusters online/down overrides when systemd is opaque
  if (def.id === "postgresql" && probe.CLUSTER_postgresql) {
    if (/\bonline\b/i.test(probe.CLUSTER_postgresql)) out.active = "running";
    if (/\bdown\b/i.test(probe.CLUSTER_postgresql)) out.active = "stopped";
  }
  return out;
}

async function resolveServiceUnit(
  client: SSHClient,
  def: EngineDef,
  probe: Record<string, string>,
): Promise<{ unit?: string; active?: string; enabled?: string }> {
  // Prefer data already collected by the batch probe
  const fromProbe = svcFromProbe(def, probe);
  if (fromProbe.unit) return fromProbe;
  if (def.embedded) return {};

  if (def.id === "postgresql") {
    const res = await run(
      client,
      shLogin(`
set +e
u=$(systemctl list-units --type=service --state=running --no-legend 'postgresql@*' 2>/dev/null | head -1 | awk '{print $1}')
[ -z "$u" ] && u=$(systemctl list-units --type=service --all --no-legend 'postgresql@*' 2>/dev/null | head -1 | awk '{print $1}')
[ -z "$u" ] && systemctl cat postgresql.service >/dev/null 2>&1 && u=postgresql.service
if [ -z "$u" ] && command -v pg_lsclusters >/dev/null 2>&1; then
  line=$(pg_lsclusters --no-header 2>/dev/null | head -1)
  if [ -n "$line" ]; then
    set -- $line
    ver=$1; cl=$2
    [ -n "$ver" ] && [ -n "$cl" ] && u="postgresql@$ver-$cl.service"
  fi
fi
echo UNIT=$u
[ -n "$u" ] && echo ACTIVE=$(systemctl is-active "$u" 2>/dev/null)
[ -n "$u" ] && echo ENABLED=$(systemctl is-enabled "$u" 2>/dev/null)
`),
      15000,
    );
    const p = parseProbe(res.stdout);
    const out: { unit?: string; active?: string; enabled?: string } = {};
    if (p.UNIT) out.unit = p.UNIT;
    if (p.ACTIVE) out.active = p.ACTIVE;
    if (p.ENABLED && /^(enabled|disabled)$/i.test(p.ENABLED)) out.enabled = p.ENABLED;
    if (probe.CLUSTER_postgresql && /\bonline\b/i.test(probe.CLUSTER_postgresql)) {
      out.active = "running";
    }
    return out;
  }

  const units = (def.units || []).map((u) => JSON.stringify(u)).join(" ");
  if (!units) return fromProbe;
  const res = await run(
    client,
    shLogin(`
set +e
for u in ${units}; do
  load=$(systemctl show -p LoadState --value "$u" 2>/dev/null)
  [ "$load" != "loaded" ] && continue
  id=$(systemctl show -p Id --value "$u" 2>/dev/null || echo "$u")
  echo UNIT=$id
  echo ACTIVE=$(systemctl is-active "$id" 2>/dev/null)
  echo ENABLED=$(systemctl is-enabled "$id" 2>/dev/null)
  exit 0
done
`),
    15000,
  );
  const p = parseProbe(res.stdout);
  const out: { unit?: string; active?: string; enabled?: string } = {};
  if (p.UNIT) out.unit = p.UNIT;
  if (p.ACTIVE) out.active = p.ACTIVE;
  if (p.ENABLED && /^(enabled|disabled)$/i.test(p.ENABLED)) out.enabled = p.ENABLED;
  return out.unit ? out : fromProbe;
}

function isDocker(
  def: EngineDef,
  probe: Record<string, string>,
): boolean {
  const lines = Object.entries(probe)
    .filter(([k]) => k.startsWith("DOCKER_PS"))
    .map(([, v]) => v.toLowerCase());
  if (!lines.length) return false;
  const images = (def.dockerImages || [def.id]).map((i) => i.toLowerCase());
  return lines.some((line) => images.some((img) => line.includes(img)));
}

function buildEngine(
  def: EngineDef,
  probe: Record<string, string>,
  svc: { unit?: string; active?: string; enabled?: string },
): DatabaseEngineInfo {
  const info: DatabaseEngineInfo = {
    id: def.id,
    name: def.name,
    installed: false,
    status: "unknown",
  };

  const hit = def.markers.some((m) => Boolean(probe[m]));
  // MariaDB often provides mysql client — require mariadb-specific markers
  let installed = hit;
  if (def.id === "mysql") {
    const ver = (probe.VER_mysql || probe.VER_mysql_cli || "").toLowerCase();
    if (ver.includes("mariadb") && !probe.BIN_mysqld && !probe.PKG_mysql) {
      installed = false;
    }
    // If only PORT_3306 and MariaDB is clearly present, don't claim MySQL
    if (
      installed &&
      !probe.BIN_mysqld &&
      !probe.PKG_mysql &&
      !probe.UNIT_mysql &&
      (probe.BIN_mariadbd || probe.BIN_mariadb || probe.PKG_mariadb || probe.UNIT_mariadb)
    ) {
      installed = false;
    }
  }

  if (!installed) return info;
  info.installed = true;

  const docker = isDocker(def, probe);
  info.docker = docker;

  if (def.port !== undefined && probe[`PORT_${def.port}`]) {
    info.port = def.port;
  } else if (def.port !== undefined && installed) {
    info.port = def.port;
  }

  if (svc.unit) info.serviceUnit = svc.unit;
  if (svc.enabled) info.enabled = svc.enabled;

  if (def.versionMarker && probe[def.versionMarker]) {
    info.version = cleanVersion(probe[def.versionMarker]!, def.name);
  } else if (def.id === "mysql" && probe.VER_mysql_cli && !info.version) {
    info.version = cleanVersion(probe.VER_mysql_cli, def.name);
  } else if (def.id === "mariadb" && probe.VER_mysql_cli && /mariadb/i.test(probe.VER_mysql_cli)) {
    info.version = cleanVersion(probe.VER_mysql_cli, def.name);
  }

  if (def.embedded) {
    info.status = "available";
    info.controllable = false;
    return info;
  }

  if (svc.active) {
    info.status = normalizeStatus(svc.active);
  } else if (def.port !== undefined && probe[`PORT_${def.port}`]) {
    info.status = "running";
  } else {
    info.status = "stopped";
  }

  info.controllable = Boolean(svc.unit) && !docker;
  return info;
}

export function registerDatabaseActions(client: SSHClient, socket: Socket) {
  /** Short TTL so Rapid Refresh / start-stop refresh stays snappy */
  let probeCache: { at: number; data: Record<string, string> } | null = null;
  const PROBE_TTL_MS = 2500;

  async function getProbe(force = false): Promise<Record<string, string>> {
    if (!force && probeCache && Date.now() - probeCache.at < PROBE_TTL_MS) {
      return probeCache.data;
    }
    const data = await batchProbe(client);
    probeCache = { at: Date.now(), data };
    return data;
  }

  socket.on("ssh:action:database", async () => {
    try {
      const probe = await getProbe(false);

      const engines: DatabaseEngineInfo[] = [];
      for (const def of ENGINE_CATALOG) {
        engines.push(buildEngine(def, probe, svcFromProbe(def, probe)));
      }

      // Drop MySQL card when it's really MariaDB
      const mysql = engines.find((e) => e.id === "mysql");
      const mariadb = engines.find((e) => e.id === "mariadb");
      if (mysql?.installed && mariadb?.installed) {
        if (
          (mysql.version && /mariadb/i.test(mysql.version)) ||
          mariadb.serviceUnit?.includes("mariadb") ||
          Boolean(probe.BIN_mariadbd || probe.BIN_mariadb || probe.UNIT_mariadb)
        ) {
          mysql.installed = false;
          mysql.status = "unknown";
          mysql.controllable = false;
        }
      }

      const installedCount = engines.filter((e) => e.installed).length;
      socket.emit("ssh:action:database", {
        engines,
        installedCount,
        ...(installedCount === 0
          ? {
              error: probe.PROBE_OK
                ? "Probe ran but found no database engines"
                : `Probe failed or returned empty. Keys=${Object.keys(probe).length}`,
            }
          : {}),
      } satisfies DatabaseOverview);
    } catch (error) {
      socket.emit("ssh:action:database", {
        engines: ENGINE_CATALOG.map((d) => ({
          id: d.id,
          name: d.name,
          installed: false,
          status: "unknown" as const,
        })),
        installedCount: 0,
        error: `Database error: ${error}`,
      } satisfies DatabaseOverview);
    }
  });

  const control = async (
    actionName: "start" | "stop",
    data: { id?: string },
  ) => {
    const event = `ssh:action:database:${actionName}`;
    try {
      const id = data?.id;
      if (!id) {
        socket.emit(event, { success: false, error: "Missing database id" });
        return;
      }
      const def = ENGINE_CATALOG.find((e) => e.id === id);
      if (!def) {
        socket.emit(event, { success: false, error: "Unknown database" });
        return;
      }
      if (def.embedded) {
        socket.emit(event, {
          success: false,
          error: `${def.name} has no background service`,
        });
        return;
      }

      // Force fresh probe for control decisions
      const probe = await getProbe(true);
      if (isDocker(def, probe)) {
        socket.emit(event, {
          success: false,
          error: `${def.name} is running in Docker — manage it with Docker`,
        });
        return;
      }

      let svc = svcFromProbe(def, probe);
      if (!svc.unit) {
        svc = await resolveServiceUnit(client, def, probe);
      }
      if (!svc.unit) {
        socket.emit(event, {
          success: false,
          error: `No systemd unit found for ${def.name}`,
        });
        return;
      }

      const res = await runSudo(client, `systemctl ${actionName} ${svc.unit}`);
      const ok = res.exitCode === 0;
      // Invalidate cache so next list reflects new status
      probeCache = null;
      socket.emit(event, {
        success: ok,
        output: res.stdout,
        error: ok ? undefined : res.stdout || `Failed to ${actionName} ${svc.unit}`,
        unit: svc.unit,
      });
    } catch (error) {
      socket.emit(event, { success: false, error: `${error}` });
    }
  };

  socket.on("ssh:action:database:start", async (data: { id?: string }) =>
    control("start", data || {}),
  );
  socket.on("ssh:action:database:stop", async (data: { id?: string }) =>
    control("stop", data || {}),
  );
}
