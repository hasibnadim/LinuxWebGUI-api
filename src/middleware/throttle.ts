import rateLimit from "express-rate-limit";

/** Basic abuse protection for HTTP routes (1 hour / 100 reqs per IP). */
export const throttle = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 100,
  message: "Too many requests from this IP, please try again later",
  standardHeaders: true,
  legacyHeaders: false,
});
