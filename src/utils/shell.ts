/** Shell-safe single-quoted string for remote bash. */
export function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

/**
 * Parse stdout sections delimited by `###LWGUI:KEY###` markers
 * (used by batched remote gather scripts).
 */
export function splitMarked(stdout: string): Record<string, string> {
  const parts = stdout.split(/###LWGUI:([A-Z0-9_]+)###\n?/);
  const out: Record<string, string> = {};
  for (let i = 1; i < parts.length; i += 2) {
    const key = parts[i];
    if (key) out[key] = (parts[i + 1] ?? "").replace(/\n$/, "");
  }
  return out;
}

/** Wrap a multi-statement remote script for `bash -lc`. */
export function bashLogin(script: string): string {
  return `bash -lc ${shellQuote(script)}`;
}
