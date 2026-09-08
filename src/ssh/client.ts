import { Client, ConnectConfig, SFTPWrapper, ClientChannel } from "ssh2";

export interface SSHConnectionConfig {
  host: string;
  port: number;
  username: string;
  password?: string;
  privateKey?: string;
}

function sanitizeExecOutput(s: string): string {
  return s
    .replace(/\r/g, "")
    .replace(/\x1B\[[0-?]*[ -/]*[@-~]/g, "")
    .replace(/\[\[sudo\]\]/g, "")
    .split("\n")
    .filter(
      (l) => !/^\s*\[sudo\]/i.test(l) && !/password for .+?:/i.test(l)
    )
    .join("\n")
    .trim();
}

export class SSHClient {
  private client: Client;
  private isConnected: boolean = false;
  private password?: string;
  /** Serialize remote execs — parallel channels often hit MaxSessions / "open failed". */
  private execTail: Promise<unknown> = Promise.resolve();

  constructor() {
    this.client = new Client();
  }

  public getPassword(): string | undefined {
    return this.password;
  }

  public async connect(config: SSHConnectionConfig): Promise<void> {
    return new Promise((resolve, reject) => {
      const connectConfig: ConnectConfig = {
        host: config.host,
        port: config.port,
        username: config.username,
      };

      if (config.password) {
        this.password = config.password;
        connectConfig.password = config.password;
      }

      if (config.privateKey) {
        connectConfig.privateKey = config.privateKey;
      }

      this.client.on("ready", () => {
        this.isConnected = true;
        resolve();
      });

      this.client.on("error", (err) => {
        this.isConnected = false;
        reject(err);
      });

      this.client.connect(connectConfig);
    });
  }

  private enqueueExec<T>(task: () => Promise<T>): Promise<T> {
    const run = this.execTail.then(task, task);
    this.execTail = run.then(
      () => undefined,
      () => undefined
    );
    return run;
  }

  private execOnce(
    command: string
  ): Promise<{ stdout: string; stderr: string; exitCode: number }> {
    return new Promise((resolve, reject) => {
      if (!this.isConnected) {
        reject(new Error("SSH client not connected"));
        return;
      }

      this.client.exec(command, (err, stream) => {
        if (err) {
          reject(err);
          return;
        }

        let stdout = "";
        let stderr = "";

        stream.on("close", (code: number) => {
          resolve({
            stdout,
            stderr,
            exitCode: code,
          });
        });

        stream.on("data", (data: Buffer) => {
          stdout += data.toString();
        });

        stream.stderr.on("data", (data: Buffer) => {
          stderr += data.toString();
        });
      });
    });
  }

  public async executeCommand(
    command: string
  ): Promise<{ stdout: string; stderr: string; exitCode: number }> {
    return this.enqueueExec(async () => {
      try {
        return await this.execOnce(command);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        // Brief backoff + one retry when the server refuses another channel
        if (/Channel open failure|open failed|Session open failed/i.test(msg)) {
          await new Promise((r) => setTimeout(r, 150));
          return this.execOnce(command);
        }
        throw err;
      }
    });
  }

  /** Interactive login shell for the web terminal (PTY). */
  public openShell(
    options: {
      cols?: number;
      rows?: number;
      term?: string;
    } = {}
  ): Promise<ClientChannel> {
    return new Promise((resolve, reject) => {
      if (!this.isConnected) {
        reject(new Error("SSH client not connected"));
        return;
      }

      this.client.shell(
        {
          term: options.term || "xterm-256color",
          cols: options.cols || 80,
          rows: options.rows || 24,
        },
        (err, stream) => {
          if (err) reject(err);
          else resolve(stream);
        }
      );
    });
  }

  public async requestSFTP(): Promise<SFTPWrapper> {
    return new Promise((resolve, reject) => {
      if (!this.isConnected) {
        reject(new Error("SSH client not connected"));
        return;
      }

      this.client.sftp((err, sftp) => {
        if (err) reject(err);
        else resolve(sftp);
      });
    });
  }

  /**
   * Build a sudo script that feeds the password on stdin (-S) and runs the
   * command via an embedded base64 payload (survives sudo env_reset).
   */
  private buildSudoPipeScript(command: string, password: string): string {
    const passB64 = Buffer.from(password, "utf-8").toString("base64");
    const cmdB64 = Buffer.from(command, "utf-8").toString("base64");
    return (
      `printf '%s\\n' "$(printf '%s' '${passB64}' | (base64 -d 2>/dev/null || base64 --decode))" ` +
      `| sudo -S -p '' bash -c 'printf %s ${cmdB64} | (base64 -d 2>/dev/null || base64 --decode) | bash'`
    );
  }

  private execSudoPtyOnce(
    command: string,
    password: string
  ): Promise<{ stdout: string; stderr: string; exitCode: number }> {
    return new Promise((resolve, reject) => {
      if (!this.isConnected) {
        reject(new Error("SSH client not connected"));
        return;
      }

      const cmdB64 = Buffer.from(command, "utf-8").toString("base64");
      // Force dumb terminal so tools like `ls` do not emit ANSI colors over PTY
      const remote =
        `export TERM=dumb CLICOLOR=0 LS_COLORS=; ` +
        `sudo -S -p '[[sudo]]' bash -c 'printf %s ${cmdB64} | (base64 -d 2>/dev/null || base64 --decode) | bash'`;

      this.client.exec(remote, { pty: true }, (err, stream) => {
        if (err) {
          reject(err);
          return;
        }

        let stdout = "";
        let stderr = "";
        let sentPassword = false;

        const consider = (chunk: string) => {
          if (!sentPassword && chunk.includes("[[sudo]]")) {
            sentPassword = true;
            stream.write(`${password}\n`);
          }
        };

        stream.on("data", (data: Buffer) => {
          const text = data.toString();
          consider(text);
          stdout += text;
        });

        stream.stderr.on("data", (data: Buffer) => {
          const text = data.toString();
          consider(text);
          stderr += text;
        });

        stream.on("close", (code: number | null) => {
          resolve({
            stdout,
            stderr,
            exitCode: code ?? 1,
          });
        });
      });
    });
  }

  public async executeSudoCommand(
    command: string,
    password: string
  ): Promise<{ stdout: string; stderr: string; exitCode: number }> {
    return this.enqueueExec(async () => {
      // Prefer non-PTY stdin password feed (clean stdout for parsers).
      let result = await this.execOnce(
        this.buildSudoPipeScript(command, password)
      );
      const combined = `${result.stderr}\n${result.stdout}`;

      // Some hosts enforce requiretty — fall back to a PTY sudo prompt.
      if (
        /requiretty|a terminal is required to read the password|must have a tty|no tty present/i.test(
          combined
        )
      ) {
        result = await this.execSudoPtyOnce(command, password);
      }

      return {
        stdout: sanitizeExecOutput(result.stdout),
        stderr: sanitizeExecOutput(result.stderr),
        exitCode: result.exitCode,
      };
    });
  }

  public async sftpWriteFile(
    remotePath: string,
    content: Buffer
  ): Promise<void> {
    const sftp = await this.requestSFTP();
    return new Promise((resolve, reject) => {
      sftp.writeFile(remotePath, content, (err) => {
        if (err) reject(err);
        else resolve();
      });
    });
  }

  public async sftpReadFile(remotePath: string): Promise<Buffer> {
    const sftp = await this.requestSFTP();
    return new Promise((resolve, reject) => {
      sftp.readFile(remotePath, (err, data) => {
        if (err) reject(err);
        else resolve(data);
      });
    });
  }

  public async disconnect(): Promise<void> {
    return new Promise((resolve) => {
      delete this.password;
      if (!this.isConnected) {
        resolve();
        return;
      }
      this.client.end();
      this.isConnected = false;
      resolve();
    });
  }
}
