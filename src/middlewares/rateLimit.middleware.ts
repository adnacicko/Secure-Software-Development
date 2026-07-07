import rateLimit, { Options } from "express-rate-limit";
import { auditLog } from '../services/audit.service'; 
import { checkCoordinatedAbuse } from '../services/alerter.service'; 

export function createRateLimiter(options: Partial<Options>) {
  return rateLimit({
    standardHeaders: "draft-7",
    legacyHeaders: false,
    message: { error: "Too many requests, please try again later." },
    ...options,
  });
}

export const globalLimiter = createRateLimiter({
  windowMs: 60 * 1000,
  limit: 100,
});

export const loginLimiter = createRateLimiter({
  windowMs: 60 * 1000,
  limit: 10,
  handler: async (req, res) => {
    await auditLog({ action: "rate_limit_hit", object: "login", req });
    await checkCoordinatedAbuse(req.ip ?? "");
    res.status(429).json({ error: "Too many login attempts." });
  },
  message: { error: "Too many login attempts. Please wait 1 minute." },
});

export const twoFaLimiter = createRateLimiter({
  windowMs: 10 * 60 * 1000,
  limit: 10,
  message: { error: "Too many 2FA attempts." },
});

export const passwordResetLimiter = createRateLimiter({
  windowMs: 10 * 60 * 1000,  
  limit: 10,                  
  message: { error: "Too many password reset attempts. Please try again later." },
});

export const registerLimiter = createRateLimiter({
  windowMs: 60 * 60 * 1000,
  limit: 5,
});

