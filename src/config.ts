import dotenv from 'dotenv';

dotenv.config();

export const config = {
  PORT: Number(process.env.PORT) || 3000,
  CORS_ORIGIN: process.env.CORS_ORIGIN || 'http://localhost:3001',
  SSH_HOST: process.env.SSH_HOST || 'localhost',
  SSH_PORT: Number(process.env.SSH_PORT) || 22,
  SSH_USERNAME: process.env.SSH_USERNAME || '',
  SSH_PASSWORD: process.env.SSH_PASSWORD || '',
  SSH_PRIVATE_KEY: process.env.SSH_PRIVATE_KEY || '',
  SSH_PRIVATE_KEY_PASSPHRASE: process.env.SSH_PRIVATE_KEY_PASSPHRASE || '',
  IS_PRODUCTION: process.env.NODE_ENV === 'production'
};
