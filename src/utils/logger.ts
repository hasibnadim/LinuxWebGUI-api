import winston from "winston";
import { config } from "../config";

const { combine, timestamp, printf, colorize } = winston.format;

const lineFormat = printf(({ level, message, timestamp: ts }) => {
  const time =
    typeof ts === "string" ? new Date(ts).toLocaleTimeString() : String(ts ?? "");
  const text =
    typeof message === "string"
      ? message
      : message != null
        ? JSON.stringify(message)
        : "";
  return `${time} ${level}: ${text}`;
});

export const logger = winston.createLogger({
  level: config.IS_PRODUCTION ? "info" : "debug",
  format: combine(timestamp(), lineFormat),
  transports: [
    new winston.transports.Console({
      format: combine(colorize(), timestamp(), lineFormat),
    }),
  ],
});
