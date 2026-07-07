import jwt, { SignOptions } from "jsonwebtoken";
import { randomUUID } from "crypto";

const ACCESS_SECRET  = process.env.JWT_ACCESS_SECRET!;
const REFRESH_SECRET = process.env.JWT_REFRESH_SECRET!;
const ACCESS_TTL     = process.env.JWT_ACCESS_TTL  ?? "15m";
const REFRESH_TTL    = process.env.JWT_REFRESH_TTL ?? "7d";

export const REFRESH_COOKIE = "rt";
export const ACCESS_COOKIE  = "access_token";

export interface SessionPayload {
  sub:      string;
  email:    string;
  username: string;
  role:     string;
}

export function signAccessToken(user: SessionPayload): string {
  const options: SignOptions = { expiresIn: ACCESS_TTL as SignOptions["expiresIn"] };
  return jwt.sign(
    { sub: user.sub, email: user.email, username: user.username, role: user.role },
    ACCESS_SECRET,
    options
  );
}

export function signRefreshToken(userId: string, ttl?: string) {
  const jti = randomUUID();
  const options: SignOptions = {
    expiresIn: (ttl ?? REFRESH_TTL) as SignOptions["expiresIn"],
    jwtid: jti,
  };
  const token = jwt.sign({ sub: userId }, REFRESH_SECRET, options);
  const { exp } = jwt.decode(token) as { exp: number };
  return { token, jti, expiresAt: new Date(exp * 1000) };
}

export function verifyAccessToken(token: string): SessionPayload {
  return jwt.verify(token, ACCESS_SECRET) as unknown as SessionPayload;
}

export function cookieOpts(expires: Date, path = "/") {
  return {
    httpOnly: true,
    secure:   process.env.NODE_ENV === "production",
    sameSite: "lax" as const,
    path,
    expires,
  };
}