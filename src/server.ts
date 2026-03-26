import express from 'express';
import { createServer } from 'http';
import { Server as SocketIOServer } from 'socket.io';
import { registerSocketHandlers } from './socket';
import { routes } from './routes';
import { corsMiddleware } from './middleware/cors';
import { config } from './config';
import { throttle } from './middleware/throttle';

export class Server {
  private app: express.Application;
  private server: any;
  private io: SocketIOServer;

  constructor() {
    this.app = express();
    this.server = createServer(this.app);
    this.io = new SocketIOServer(this.server, {
      cors: {
        origin: config.CORS_ORIGIN,
        methods: ['GET', 'POST']
      }
    });

    this.setupMiddleware();
    this.setupRoutes();
    this.setupSocketIO();
  }

  private setupMiddleware(): void {
    this.app.use(throttle);
    this.app.use(corsMiddleware);
    this.app.use(express.json());
  }

  private setupRoutes(): void {
    this.app.use('/', routes);
  }

  private setupSocketIO(): void {
    registerSocketHandlers(this.io);
  }

  public async start(port: number): Promise<void> {
    return new Promise((resolve, reject) => {
      this.server.listen(port, () => {
        console.log(`Server running on port ${port}`);
        // health api url
        console.log(`Health API:\t http://localhost:${port}/api/health`);
        // info
        console.log(`Info:\t\t http://localhost:${port}/api/info`);
        resolve();
      }).on('error', reject);
    });
  }

  public stop(): void {
    this.server.close();
    this.io.close();
  }
}
