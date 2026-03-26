import winston from "winston";
import { config } from "../config";
const { combine, timestamp, prettyPrint, label, printf } = winston.format;

const logger = winston.createLogger({
  level: "info",
  format: combine(timestamp(), prettyPrint()),
  // defaultMeta: { service: "request" },
  transports: [],
});

if (!config.IS_PRODUCTION) {
  const consolFormate = printf(({ level, message, label, timestamp }) => {
    let t = new Date(timestamp as unknown as string);
    // Handle both string messages and structured objects
    let data = '';
    if (typeof message === 'string') {
      data = message; 
    } else if (typeof message === 'object' && message !== null) {
      data = `${(message as any).endpoint} | ${(message as any).response?.data?.code} | ${(message as any).request?.byteSize || 0} -> ${(message as any).response?.byteSize || 0}`;
    } else {
      data = String(message);
    }
    return `${t.toLocaleTimeString()} [${label}] ${level}: ${data}`;
  });
  logger.add(
    new winston.transports.Console({
      format: combine(label({ label: "HTTP" }), consolFormate),
    }),
  );
} else {
  logger.add(
    new winston.transports.File({
      filename: "storage/logs/error.log",
      level: "error",
    }),
  );
  logger.add(
    new winston.transports.File({
      filename: "storage/logs/warn.log",
      level: "warn",
    }),
  );
  logger.add(
    new winston.transports.File({
      filename: "storage/logs/info.log",
      level: "info",
    }),
  );
}
const debug = (...args: any[]) => {
  if (!config.IS_PRODUCTION) {
    console.debug(...args);
  }
};
export { logger, debug };
