import type { SSHClient } from "../ssh/client";

export type SudoPayload = { sudoPassword?: string };

export type ExecResult = {
  stdout: string;
  stderr: string;
  exitCode: number;
  needsSudo: boolean;
};

export function isPermissionError(text: string, error?: unknown): boolean {
  const msg =
    `${text} ${error instanceof Error ? error.message : error || ""}`.toLowerCase();
  return /permission denied|operation not permitted|read-only file system|access denied|not permitted|eacces|eperm|must be root|you need to be root|a password is required|not allowed|sudo:|cannot remove|cannot create|cannot unlink|cannot move|cannot open|cannot access|cannot touch|cannot stat|cannot write|denied/.test(
    msg
  );
}

export function isSudoAuthError(text: string): boolean {
  return /sorry|incorrect password|try again|not in the sudoers|a password is required|no password|authentication failure|is not in the sudoers|not allowed to execute/i.test(
    text
  );
}

export function errorMessage(error: unknown, fallback = "Unknown error"): string {
  if (error instanceof Error && error.message) return error.message;
  if (typeof error === "string" && error) return error;
  return fallback;
}

type RunElevatedOptions = {
  /** Prepend LC_ALL=C for stable English diagnostics */
  localeC?: boolean;
  /**
   * When exitCode !== 0, suggest sudo even without a clear permission string
   * (useful for firewall tools that fail generically).
   */
  suggestSudoOnFail?: boolean | ((command: string, combined: string) => boolean);
};

/**
 * Run a remote command, optionally via sudo -S, and report whether elevation is needed.
 */
export async function runElevated(
  client: SSHClient,
  command: string,
  sudoPassword?: string,
  options: RunElevatedOptions = {}
): Promise<ExecResult> {
  const locale = options.localeC !== false;
  const cmd = locale ? `export LC_ALL=C; ${command}` : command;

  if (sudoPassword) {
    const result = await client.executeSudoCommand(cmd, sudoPassword);
    const combined = `${result.stderr}\n${result.stdout}`;
    const authFail = isSudoAuthError(combined);
    return {
      ...result,
      needsSudo: authFail,
      stderr: authFail
        ? result.stderr ||
          result.stdout ||
          "Invalid sudo password or sudo access denied"
        : result.stderr,
    };
  }

  const result = await client.executeCommand(cmd);
  const combined = `${result.stderr}\n${result.stdout}`;

  if (result.exitCode !== 0 && isPermissionError(combined)) {
    return { ...result, needsSudo: true };
  }

  if (result.exitCode !== 0 && options.suggestSudoOnFail) {
    const suggest =
      typeof options.suggestSudoOnFail === "function"
        ? options.suggestSudoOnFail(command, combined)
        : true;
    if (suggest) {
      return {
        ...result,
        needsSudo: true,
        stderr:
          result.stderr.trim() ||
          result.stdout.trim() ||
          "Permission denied — sudo required",
      };
    }
  }

  return { ...result, needsSudo: false };
}
