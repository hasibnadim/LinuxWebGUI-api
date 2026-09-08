import { createServer, type Server as HttpServer } from "http";
import express from "express";
import { Server as SocketIOServer } from "socket.io";
import { registerSocketHandlers } from "./socket";
import { routes } from "./routes";
import { corsMiddleware } from "./middleware/cors";
import { config } from "./config";
import { throttle } from "./middleware/throttle";
import { logger } from "./utils/logger";

export class Server {
  private app: express.Application;
  private server: HttpServer;
  private io: SocketIOServer;

  constructor() {
    this.app = express();
    this.server = createServer(this.app);
    this.io = new SocketIOServer(this.server, {
      cors: {
        origin: config.CORS_ORIGIN,
        methods: ["GET", "POST"],
      },
      maxHttpBufferSize: 100 * 1024 * 1024,
    });

    this.setupMiddleware();
    this.setupRoutes();
    this.setupSocketIO();
  }

  private setupMiddleware(): void {
    this.app.use(throttle);
    this.app.use(corsMiddleware);
    this.app.use(express.json({ limit: "2mb" }));
  }

  private setupRoutes(): void {
    this.app.use("/", routes);
  }

  private setupSocketIO(): void {
    registerSocketHandlers(this.io);
  }

  public start(port: number): Promise<void> {
    return new Promise((resolve, reject) => {
      this.server
        .listen(port, () => {
          logger.info(`LinuxWeb API listening on :${port}`);
          logger.info(`Health  http://localhost:${port}/health`);
          logger.info(`Info    http://localhost:${port}/info`);
          resolve();
        })
        .on("error", reject);
    });
  }

  public stop(): void {
    this.server.close();
    this.io.close();
  }
}
