import { config } from './config';
import { Server } from './server';

const server = new Server(); 

server.start(config.PORT).catch(console.error);
