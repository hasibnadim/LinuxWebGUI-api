import type { Socket } from "socket.io";
import { errorMessage, isPermissionError } from "./sudo";

export type ActionFailure = {
  success: false;
  error: string;
  needsSudo?: boolean;
};

export function emitFailure(
  socket: Socket,
  event: string,
  error: unknown,
  extras?: { needsSudo?: boolean }
): void {
  const payload: ActionFailure = {
    success: false,
    error: errorMessage(error),
  };
  if (extras?.needsSudo != null) payload.needsSudo = extras.needsSudo;
  else if (isPermissionError("", error)) payload.needsSudo = true;
  socket.emit(event, payload);
}

/** Clear previously registered domain action listeners (safe reconnect). */
export function clearActionListeners(socket: Socket): void {
  const prefixes = ["ssh:action:", "network:action:", "fs:action:", "term:"];
  for (const name of socket.eventNames()) {
    const n = String(name);
    if (prefixes.some((p) => n.startsWith(p))) {
      socket.removeAllListeners(n);
    }
  }
}
