import { Request, Response, NextFunction } from "express";
import { verifyAccessToken, SessionPayload } from "../services/session.service";

declare global {
  namespace Express {
    interface Request { user?: SessionPayload; }
  }
}

export function requireAuth(req: Request, res: Response, next: NextFunction) {
  const token = req.cookies?.access_token;

  if (!token) {
    return res.status(401).json({ error: "not_authenticated" });
  }

  try {
    req.user = verifyAccessToken(token);
    return next(); 
  } catch (err: any) {
    if (err.name === "TokenExpiredError") {
      return res.status(401).json({ error: "token_expired" });
    }
    return res.status(401).json({ error: "invalid_token" });
  }
}

export function requireAdmin(req: Request, res: Response, next: NextFunction) {
  if (req.user?.role !== 'admin') {
    return res.status(403).json({ error: 'forbidden' });
  }
  next();
}