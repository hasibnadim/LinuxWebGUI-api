import { config } from "./config";
import { Server } from "./server";
import { logger } from "./utils/logger";

const server = new Server();

server.start(config.PORT).catch((err) => {
  logger.error(`Failed to start server: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
