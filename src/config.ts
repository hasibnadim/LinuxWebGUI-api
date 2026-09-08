import dotenv from "dotenv";

dotenv.config();

export const config = {
  PORT: Number(process.env.PORT) || 3000,
  CORS_ORIGIN: process.env.CORS_ORIGIN || "http://localhost:3001",
  IS_PRODUCTION: process.env.NODE_ENV === "production",
};
