import { Router } from "express";
import { Request, Response } from "express";
import { generateVerificationCode, storeVerificationCode, validateVerificationCode, storeVerificationCodeByEmail, validateVerificationCodeByEmail,  generateRecoveryCodes, validateRecoveryCode, } from "../services/twoFactorService";
import { sendSmsVerificationCode } from "../services/smsService";
import { isPasswordPwned } from "../services/hibp.service";
import { hashPassword, verifyPassword } from "../utils/password.util";
import { setup2FA, verify2FA } from '../controllers/authController';
import pool from "../config/db";
import crypto from 'crypto';
import { sendVerificationEmail, send2FAEmail  } from '../services/emailService';
import { validateRegistrationInput } from '../services/validation.service';
import { verifyHCaptcha } from '../services/hcaptcha.service';
import { googleLogin, googleCallback, githubLogin, githubCallback } from "../controllers/authController";
import jwt from "jsonwebtoken";
import { signAccessToken, signRefreshToken, cookieOpts, REFRESH_COOKIE, ACCESS_COOKIE } from "../services/session.service";
import { requireAuth, requireAdmin } from "../middlewares/auth.middleware";
import { randomBytes } from 'crypto';
import { auditLog } from "../services/audit.service";
import { ResultSetHeader } from 'mysql2';
import { globalLimiter, loginLimiter, twoFaLimiter, passwordResetLimiter, registerLimiter } from "../middlewares/rateLimit.middleware";
import { createRateLimiter } from "../middlewares/rateLimit.middleware"; 
import { checkAndAlert } from "../services/alerter.service";
import { sendPasswordResetEmail, sendPasswordResetConfirmationEmail } from '../services/emailService';


export const router = Router();


router.get("/", (_req, res) => {
  res.json({ status: "Hello World" });
});

router.get("/health", (_req, res) => {
  res.status(200).json({ status: "ok" });
});


router.post("/register", registerLimiter, async (req, res) => {
  try {
    const { fullName, email, username, password, phone } = req.body;

    const errors: string[] = [];

    if (!fullName || fullName.trim().length === 0) {
      errors.push("Full name is required");
    } else {
      if (fullName.trim().length < 3)
        errors.push("Full name must be at least 3 characters");
      if (fullName.trim().length > 100)
        errors.push("Full name must not exceed 100 characters");
      if (/<[^>]*>/i.test(fullName))
        errors.push("Full name must not contain HTML or script tags");
    }


    if (!username || username.trim().length === 0) {
      errors.push("Username is required");
    } else {
      if (username.length <= 3)
        errors.push("Username must be longer than 3 characters");
      if (!/^[a-zA-Z0-9]+$/.test(username))
        errors.push("Username must contain only letters and numbers (no spaces or special characters)");

      const [reservedRows]: any = await pool.execute(
        "SELECT id FROM reserved_usernames WHERE username = ? LIMIT 1",
        [username.toLowerCase()]
      );
      if (reservedRows.length > 0)
        errors.push("This username is reserved");
    }

  
    if (!email || email.trim().length === 0) {
      errors.push("Email is required");
    } else {
      const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
      if (!emailRegex.test(email)) {
        errors.push("Email must be in a valid format (e.g., example@domain.com)");
      } else {
        try {
          const emailValidation = await validateRegistrationInput(phone, email);
          if (!emailValidation.valid) {
            errors.push(...emailValidation.errors);
          }
        } catch (validationError) {
          console.error("Email validation error:", validationError);
        }
      }
    }

    
    if (!password || password.length < 8) {
      errors.push("Password must be at least 8 characters");
    } else {
      const hasUpper   = /[A-Z]/.test(password);
      const hasLower   = /[a-z]/.test(password);
      const hasNumber  = /\d/.test(password);
      const hasSpecial = /[@$!%*?&]/.test(password);

      if (!hasUpper || !hasLower || !hasNumber || !hasSpecial) {
        errors.push("Password must include uppercase, lowercase, number, and special character (@$!%*?&)");
      } else {
      
        try {
          const pwned = await isPasswordPwned(password);
          if (pwned) {
            errors.push("This password has appeared in a known data breach. Please choose a different password.");
          }
        } catch (hibpError) {
          
          console.error("HIBP check failed (non-blocking):", hibpError);
        }
      }
    }

    
    const phoneRegex = /^\d{10,15}$/;
    if (!phone || !phoneRegex.test(phone.replace(/\D/g, ""))) {
      errors.push("Valid phone number is required (10-15 digits)");
    }

    if (errors.length > 0) {
      return res.status(400).json({ success: false, errors });
    }

    
    const hashedPassword = await hashPassword(password);

    const [existing] = await pool.execute<any[]>(
      "SELECT id, username, email, phone FROM users WHERE email = ? OR username = ? OR phone = ?",
      [email, username, phone]
    );

    if (existing.length > 0) {
      const taken = existing[0];
      let field = "Username or email";
      if (taken.email === email) field = "Email";
      else if (taken.username === username) field = "Username";
      else if (taken.phone === phone) field = "Phone number";  
      
      return res.status(400).json({
        success: false,
        errors: [`${field} is already registered.`],
      });
    }

    const token = crypto.randomBytes(32).toString('hex');
    const expires = new Date(Date.now() + 15 * 60 * 1000);

    const [result] = await pool.execute<ResultSetHeader>(
      "INSERT INTO users (fullName, username, password, email, phone, verification_token, verification_token_expires) VALUES (?, ?, ?, ?, ?, ?, ?)",
      [fullName, username, hashedPassword, email, phone, token, expires]
    );

    const newUserId = result.insertId; 

    await auditLog({
      action: "user_registered",
      object: "user",
      objectId: String(newUserId),
      req,
    });

    await sendVerificationEmail(email, token);

    return res.status(200).json({
      success: true,
      message: "Registration successful. Please verify your email.",
    });

  } catch (error: any) {
      if (error.code === "ER_DUP_ENTRY") {
        const message = error.sqlMessage || "";
        let field = "Username or email";
        if (message.includes("username")) field = "Username";
        else if (message.includes("email")) field = "Email";

        return res.status(400).json({
          success: false,
          errors: [`${field} is already taken.`],
        });
      }

      console.error("Register error:", error);
      return res.status(500).json({ success: false, message: "Internal server error" });
    }
});



router.post("/login", loginLimiter, async (req, res) => {
  try {
    const { identifier, password } = req.body;
    const hcaptchaToken = req.body['h-captcha-response'];
    const ip = req.ip ?? "";

    const errors: string[] = [];
    if (!identifier) errors.push("Username or email is required");
    if (!password) {
      errors.push("Password is required");
    } else if (password.length < 8) {
      errors.push("Password must be at least 8 characters");
    }
    if (errors.length > 0)
      return res.status(400).json({ success: false, errors });

    const [attemptRows]: any = await pool.query(
      `SELECT COUNT(*) as count FROM audit_logs
       WHERE action = 'login_failed' AND ip_address = ?
       AND created_at > DATE_SUB(NOW(), INTERVAL 15 MINUTE)`,
      [ip]
    );
    const failedCount = attemptRows[0].count;
    const captchaRequired = failedCount >= 3;

    if (captchaRequired) {
      if (!hcaptchaToken) {
        return res.status(400).json({
          success: false,
          captchaRequired: true,
          errors: ["Too many failed attempts. Please complete the CAPTCHA."]
        });
      }
      const captchaPassed = await verifyHCaptcha(hcaptchaToken);
      if (!captchaPassed) {
        return res.status(400).json({
          success: false,
          captchaRequired: true,
          errors: ["CAPTCHA verification failed. Please try again."]
        });
      }
    }

    const [rows]: any = await pool.execute(
      "SELECT * FROM users WHERE username = ? OR email = ? LIMIT 1",
      [identifier, identifier]
    );

    const genericError = "Invalid credentials";

    if (!rows || rows.length === 0) {
      await auditLog({
        action: "login_failed",
        object: "login",
        requestData: { identifier },
        req,
      });
      return res.status(400).json({
        success: false,
        captchaRequired: failedCount + 1 >= 3,
        errors: [genericError]
      });
    }

    const user = rows[0];

    if (user.is_blocked) {
      await auditLog({
        action: "login_blocked_account",
        actorId: user.id,
        object: "user",
        objectId: String(user.id),
        req,
      });
      return res.status(403).json({
        success: false,
        errors: ["Your account has been blocked. Please contact support."]
      });
    }

    const passwordMatches = await verifyPassword(password, user.password);
    if (!passwordMatches) {
      await auditLog({
        action: "login_failed",
        actorId: user.id,
        object: "user",
        objectId: String(user.id),
        requestData: { identifier },
        req,
      });
      await checkAndAlert(ip, identifier, user?.id).catch(console.error);
      return res.status(400).json({
        success: false,
        captchaRequired: failedCount + 1 >= 3,
        errors: [genericError]
      });
    }

    if (!user.is_verified) {
      return res.status(400).json({
        success: false,
        errors: ["Please verify your email address before logging in."]
      });
    }

    if (!user.is_2fa_enabled) {
      return res.status(200).json({
        success: false,
        requires2FASetup: true,
        message: "You must set up 2FA before continuing.",
        data: { userId: user.id }
      });
    }

    const incomingDeviceToken = req.cookies?.device_token;
    if (incomingDeviceToken) {
      const [deviceRows]: any = await pool.execute(
        `SELECT id FROM trusted_devices
        WHERE user_id = ? AND device_token = ? AND expires_at > NOW()
        LIMIT 1`,
        [user.id, incomingDeviceToken]
      );

      if (deviceRows.length > 0) {
        const access = signAccessToken({
          sub:      String(user.id),
          email:    user.email,
          username: user.username,
          role:     user.role,
        });

        const { token: refresh, jti, expiresAt } = signRefreshToken(String(user.id), "10d");

        await pool.execute(
          `INSERT INTO refresh_tokens (jti, user_id, expires_at, user_agent, ip)
          VALUES (?, ?, ?, ?, ?)`,
          [jti, user.id, expiresAt, req.headers["user-agent"] ?? null, req.ip ?? null]
        );

        res.cookie(REFRESH_COOKIE, refresh, cookieOpts(expiresAt, "/"));
        res.cookie(ACCESS_COOKIE,  access,  cookieOpts(new Date(Date.now() + 15 * 60 * 1000)));

        await auditLog({
          action: "login_success_trusted_device",
          actorId: user.id,
          actorRole: user.role,
          object: "user",
          objectId: String(user.id),
          req,
        });

        return res.status(200).json({
          success: true,
          trustedDevice: true,
          message: "Logged in via trusted device.",
        });
      }
    }

    const twoFaMethod = req.body.twoFaMethod === 'email' ? 'email' : 'sms';
    const verificationCode = generateVerificationCode();

    if (twoFaMethod === 'email') {
      await storeVerificationCodeByEmail(user.email, verificationCode);
      await send2FAEmail(user.email, verificationCode);
      return res.status(200).json({
        success: true,
        message: "Verification code sent to your email.",
        data: { email: user.email, twoFaMethod: 'email' },
      });
    } else {
      await storeVerificationCode(user.phone, verificationCode);
      await sendSmsVerificationCode(user.phone, verificationCode);
      return res.status(200).json({
        success: true,
        message: "Verification code sent to your phone.",
        data: { phoneNumber: user.phone, twoFaMethod: 'sms' },
      });
    }

  } catch (error) {
    console.error("Login error:", error);
    return res.status(500).json({ success: false, message: "Internal server error" });
  }
});


router.post("/auth/2fa", twoFaLimiter, async (req: Request, res: Response) => {
  try {
    const { phoneNumber, email: emailParam, code, trustDevice, twoFaMethod, recoveryCode } = req.body;

    if (recoveryCode) {
      if (!emailParam && !phoneNumber) {
        res.status(400).json({ success: false, message: "Identifier required" });
        return;
      }
      const [recUserRows]: any = await pool.execute(
        emailParam
          ? "SELECT id, email, username, role FROM users WHERE email = ? LIMIT 1"
          : "SELECT id, email, username, role FROM users WHERE phone = ? LIMIT 1",
        [emailParam || phoneNumber]
      );
      if (!recUserRows.length) {
        res.status(404).json({ success: false, message: "User not found" });
        return;
      }
      const recUser = recUserRows[0];
      const valid = await validateRecoveryCode(recUser.id, recoveryCode);
      if (!valid) {
        res.status(401).json({ success: false, message: "Invalid or already used recovery code" });
        return;
      }

      const access = signAccessToken({
        sub: String(recUser.id), email: recUser.email,
        username: recUser.username, role: recUser.role,
      });
      const { token: refresh, jti, expiresAt } = signRefreshToken(String(recUser.id));
      await pool.execute(
        `INSERT INTO refresh_tokens (jti, user_id, expires_at, user_agent, ip) VALUES (?, ?, ?, ?, ?)`,
        [jti, recUser.id, expiresAt, req.headers["user-agent"] ?? null, req.ip ?? null]
      );
      res.cookie(REFRESH_COOKIE, refresh, cookieOpts(expiresAt, "/"));
      res.cookie(ACCESS_COOKIE, access, cookieOpts(new Date(Date.now() + 15 * 60 * 1000)));
      await auditLog({
        action: "login_recovery_code",
        actorId: recUser.id,
        actorRole: recUser.role,
        object: "user",
        objectId: String(recUser.id),
        req,
      });
      res.status(200).json({ success: true, message: "Logged in via recovery code." });
      return;
    }

    if (!code) {
      res.status(400).json({ success: false, message: "Code is required" });
      return;
    }

    if (!/^\d{6}$/.test(code)) {
      res.status(400).json({ success: false, message: "Code must be exactly 6 digits" });
      return;
    }

    let isValid = false;
    let rows: any;

    if (twoFaMethod === 'email') {
      if (!emailParam) {
        res.status(400).json({ success: false, message: "Email is required" });
        return;
      }
      isValid = await validateVerificationCodeByEmail(emailParam, code);
      if (!isValid) {
        res.status(401).json({ success: false, message: "Invalid verification code" });
        return;
      }
      [rows] = await pool.execute(
        "SELECT id, email, username, role FROM users WHERE email = ? LIMIT 1",
        [emailParam]
      ) as any;
    } else {
      if (!phoneNumber) {
        res.status(400).json({ success: false, message: "Phone number is required" });
        return;
      }
      isValid = await validateVerificationCode(phoneNumber, code);
      if (!isValid) {
        res.status(401).json({ success: false, message: "Invalid verification code" });
        return;
      }
      [rows] = await pool.execute(
        "SELECT id, email, username, role FROM users WHERE phone = ? LIMIT 1",
        [phoneNumber]
      ) as any;
    }

    if (!rows.length) {
      res.status(404).json({ success: false, message: "User not found" });
      return;
    }

    const user = rows[0];

    const isTrusted = trustDevice === true;

    if (isTrusted) {
      const deviceToken = randomBytes(32).toString("hex");
      const deviceExpires = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);
      await pool.query(
        `INSERT INTO trusted_devices (user_id, device_token, user_agent, ip, expires_at)
          VALUES (?, ?, ?, ?, ?)`,
        [user.id, deviceToken, req.headers["user-agent"] || null, req.ip || null, deviceExpires]
      );
      res.cookie("device_token", deviceToken, cookieOpts(deviceExpires, "/"));
    }

    const access = signAccessToken({
      sub:      String(user.id),
      email:    user.email,
      username: user.username,
      role:     user.role,
    });

    const { token: refresh, jti, expiresAt } = signRefreshToken(
      String(user.id),
      isTrusted ? "10d" : undefined
    );

    await pool.execute(
      `INSERT INTO refresh_tokens (jti, user_id, expires_at, user_agent, ip)
      VALUES (?, ?, ?, ?, ?)`,
      [jti, user.id, expiresAt, req.headers["user-agent"] ?? null, req.ip ?? null]
    );

    res.cookie(REFRESH_COOKIE, refresh, cookieOpts(expiresAt, "/"));
    res.cookie(ACCESS_COOKIE,  access,  cookieOpts(new Date(Date.now() + 15 * 60 * 1000)));

    await auditLog({
      action: "login_success",
      actorId: user.id,
      actorRole: user.role,
      object: "user",
      objectId: String(user.id),
      req,
    });

    res.status(200).json({ success: true, message: "2FA verification successful. You are now logged in." });
  } catch (error) {
    console.error("2FA error:", error);
    res.status(500).json({ success: false, message: "Internal server error" });
  }
});

router.post('/auth/2fa/setup', setup2FA);
router.post('/auth/2fa/verify', verify2FA);


router.get('/verify-email', async (req, res) => {
  try {
    const token = req.query.token as string;

    if (!token) {
      return res.status(400).json({ success: false, message: 'Token is required' });
    }

    const [rows]: any = await pool.execute(
      'SELECT * FROM users WHERE verification_token = ? LIMIT 1',
      [token]
    );

    if (!rows.length) {
      return res.status(400).json({ success: false, message: 'Invalid token' });
    }

    const user = rows[0];

    if (new Date() > new Date(user.verification_token_expires)) {
      return res.status(400).json({ success: false, message: 'Token has expired' });
    }

    await pool.execute(
      'UPDATE users SET is_verified = TRUE WHERE id = ?',
      [user.id]
    );

    await auditLog({
      action: "email_verified",
      actorId: user.id,
      object: "user",
      objectId: String(user.id),
      req,
    });

    return res.status(200).json({ success: true, message: 'Email verified successfully. You can now log in.' });

  } catch (error) {
    console.error('Verify email error:', error);
    return res.status(500).json({ success: false, message: 'Internal server error' });
  }
});

router.get("/google-login", googleLogin);
router.get("/google-callback", googleCallback);

router.get("/github-login", githubLogin);
router.get("/github-callback", githubCallback);

router.post("/auth/refresh", createRateLimiter({ windowMs: 60*1000, limit: 20 }), async (req, res) => {
  const rt = req.cookies?.[REFRESH_COOKIE];
  if (!rt) return res.status(401).json({ error: "no_refresh_token" });

  let payload: any;
  try {
    payload = jwt.verify(rt, process.env.JWT_REFRESH_SECRET!);
  } catch {
    res.clearCookie(REFRESH_COOKIE, { path: "/api" });
    return res.status(401).json({ error: "invalid_refresh" });
  }

  const [rows]: any = await pool.query(
    `SELECT user_id, revoked_at, expires_at
     FROM refresh_tokens WHERE jti = ? LIMIT 1`,
    [payload.jti]
  );
  const row = rows[0];

  if (!row || row.revoked_at !== null || new Date(row.expires_at) < new Date()) {
    if (row && row.revoked_at !== null) {
      await auditLog({
        action: "refresh_token_reuse_detected",
        actorId: row.user_id,
        object: "refresh_token",
        objectId: payload.jti,
        req,
      });
    }
    res.clearCookie(REFRESH_COOKIE, { path: "/" });
    return res.status(401).json({ error: "invalid_refresh" });
  }

  const [userRows]: any = await pool.query(
    "SELECT id, email, username, role FROM users WHERE id = ? LIMIT 1",
    [row.user_id]
  );
  const user = userRows[0];
  if (!user) return res.status(401).json({ error: "user_not_found" });

  const newAccess = signAccessToken({
    sub: String(user.id), email: user.email,
    username: user.username, role: user.role
  });

  const oldExpiresAt = new Date(row.expires_at);
  const remainingMs  = oldExpiresAt.getTime() - Date.now();
  const sevenDaysMs  = 7 * 24 * 60 * 60 * 1000;
  const refreshTtl   = remainingMs > sevenDaysMs ? "10d" : undefined;

  const { token: newRefresh, jti: newJti, expiresAt } = signRefreshToken(
    String(user.id),
    refreshTtl
  );

  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();

    await conn.query(
      `INSERT INTO refresh_tokens (jti, user_id, expires_at, user_agent, ip)
       VALUES (?, ?, ?, ?, ?)`,
      [newJti, user.id, expiresAt, req.headers["user-agent"] ?? null, req.ip ?? null]
    );

    await conn.query(
      `UPDATE refresh_tokens
       SET revoked_at = NOW(), replaced_by = ?
       WHERE jti = ? AND revoked_at IS NULL`,
      [newJti, payload.jti]
    );

    await conn.commit();
  } catch (err) {
    await conn.rollback();
    throw err;
  } finally {
    conn.release();
  }

  res.cookie(REFRESH_COOKIE, newRefresh, cookieOpts(expiresAt, "/"));
  res.cookie(ACCESS_COOKIE,  newAccess,  cookieOpts(new Date(Date.now() + 15 * 60 * 1000)));
  return res.json({ status: "ok" });
});


router.post("/auth/logout", async (req, res) => {
  const rt = req.cookies?.[REFRESH_COOKIE];
  let actorId: number | null = null;

  if (rt) {
    try {
      const payload: any = jwt.verify(rt, process.env.JWT_REFRESH_SECRET!);
      if (payload?.jti) {
        await pool.query(
          `UPDATE refresh_tokens SET revoked_at = NOW()
           WHERE jti = ? AND revoked_at IS NULL`,
          [payload.jti]
        );
      }
      if (payload?.sub) {
        actorId = Number(payload.sub);
      }
    } catch {
    }
  }

  await auditLog({
    action: "logout",
    actorId: actorId,
    object: "session",
    req,
  });

  res.clearCookie(REFRESH_COOKIE, { path: "/" });
  res.clearCookie(ACCESS_COOKIE,  { path: "/" });
  return res.json({ status: "ok" });
});

router.get("/me",      requireAuth, (req, res) => res.json({ user: req.user }));

router.get("/admin/users", requireAuth, requireAdmin, async (req, res) => {
  const [users]: any = await pool.execute(
    "SELECT id, username, email, role, is_blocked, is_verified, is_2fa_enabled FROM users"
  );
  res.json({ users });
});

router.post("/admin/users/:id/block", requireAuth, requireAdmin, async (req, res) => {
  await pool.execute("UPDATE users SET is_blocked = TRUE WHERE id = ?", [req.params.id]);
  await auditLog({ action: "user_blocked", actorId: Number(req.user!.sub), objectId: String(req.params.id), object: "user", req });
  res.json({ success: true });
});

router.post("/admin/users/:id/unblock", requireAuth, requireAdmin, async (req, res) => {
  await pool.execute("UPDATE users SET is_blocked = FALSE WHERE id = ?", [req.params.id]);
  await auditLog({ action: "user_unblocked", actorId: Number(req.user!.sub), objectId: String(req.params.id), object: "user", req });
  res.json({ success: true });
});

router.get("/admin/logs", requireAuth, requireAdmin, async (req, res) => {
  const page   = Math.max(1, Number(req.query.page)  || 1);
  const limit  = Math.min(100, Number(req.query.limit) || 30);
  const offset = (page - 1) * limit;
  const action = req.query.action ? `%${req.query.action}%` : null;
  const ip     = req.query.ip     ? `%${req.query.ip}%`     : null;

  const conditions: string[] = [];
  const params: any[]        = [];
  if (action) { conditions.push("action LIKE ?");     params.push(action); }
  if (ip)     { conditions.push("ip_address LIKE ?"); params.push(ip);    }

  const where = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';
  params.push(limit, offset);

  const [logs]: any = await pool.query(
    `SELECT id, actor_id, actor_role, action, object, object_id, ip_address, created_at
     FROM audit_logs ${where} ORDER BY id DESC LIMIT ? OFFSET ?`,
    params
  );
  res.json({ logs });
});

router.get("/sessions", requireAuth, async (req, res) => {
  const [sessions]: any = await pool.query(
    `SELECT jti, issued_at, expires_at, user_agent, ip
     FROM refresh_tokens
     WHERE user_id = ? AND revoked_at IS NULL AND expires_at > NOW()
     ORDER BY issued_at DESC`,
    [req.user!.sub]
  );
  res.json({ sessions });
});

router.delete("/sessions/:jti", requireAuth, async (req, res) => {
  await pool.query(
    `UPDATE refresh_tokens SET revoked_at = NOW()
     WHERE jti = ? AND user_id = ? AND revoked_at IS NULL`,
    [req.params.jti, req.user!.sub]
  );
  await auditLog({
    action: "session_revoked",
    actorId: Number(req.user!.sub),
    object: "session",
    objectId: String(req.params.jti),
    req,
  });
  res.json({ success: true });
});


router.get("/devices", requireAuth, async (req, res) => {
  const [devices]: any = await pool.query(
    `SELECT id, device_token, user_agent, ip, created_at, expires_at
     FROM trusted_devices
     WHERE user_id = ? AND expires_at > NOW()
     ORDER BY expires_at DESC`,
    [req.user!.sub]
  );
  res.json({ devices });
});

router.delete("/devices/:id", requireAuth, async (req, res) => {
  await pool.query(
    `DELETE FROM trusted_devices WHERE id = ? AND user_id = ?`,
    [req.params.id, req.user!.sub]
  );
  await auditLog({
    action: "trusted_device_revoked",
    actorId: Number(req.user!.sub),
    object: "trusted_device",
    objectId: String(req.params.id),
    req,
  });
  res.json({ success: true });
});

router.get("/admin/reserved-usernames", requireAuth, requireAdmin, async (req, res) => {
  const [rows]: any = await pool.execute(
    "SELECT id, username, created_at FROM reserved_usernames ORDER BY username ASC"
  );
  res.json({ reserved: rows });
});

router.post("/admin/reserved-usernames", requireAuth, requireAdmin, async (req, res) => {
  const { username } = req.body;
  if (!username || username.trim().length === 0)
    return res.status(400).json({ success: false, message: "Username is required" });

  try {
    await pool.execute(
      "INSERT INTO reserved_usernames (username) VALUES (?)",
      [username.trim().toLowerCase()]
    );
    await auditLog({
      action: "reserved_username_added",
      actorId: Number(req.user!.sub),
      object: "reserved_username",
      objectId: username.trim().toLowerCase(),
      req,
    });
    res.json({ success: true });
  } catch (e: any) {
    if (e.code === "ER_DUP_ENTRY")
      return res.status(400).json({ success: false, message: "Already reserved" });
    throw e;
  }
});

router.delete("/admin/reserved-usernames/:id", requireAuth, requireAdmin, async (req, res) => {
  const [rows]: any = await pool.execute(
    "SELECT username FROM reserved_usernames WHERE id = ?", [req.params.id]
  );
  if (!rows.length)
    return res.status(404).json({ success: false, message: "Not found" });

  await pool.execute("DELETE FROM reserved_usernames WHERE id = ?", [req.params.id]);
  await auditLog({
    action: "reserved_username_removed",
    actorId: Number(req.user!.sub),
    object: "reserved_username",
    objectId: rows[0].username,
    req,
  });
  res.json({ success: true });
});

router.post("/auth/sso-2fa", twoFaLimiter, async (req: Request, res: Response) => {
  const { pendingToken, code, twoFaMethod } = req.body;

  if (!pendingToken || !code) {
    res.status(400).json({ success: false, message: "Token and code are required" });
    return;
  }

  if (!/^\d{6}$/.test(code)) {
    res.status(400).json({ success: false, message: "Code must be exactly 6 digits" });
    return;
  }

  const [tokenRows]: any = await pool.execute(
    `SELECT * FROM sso_pending_tokens WHERE token = ? AND expires_at > NOW() LIMIT 1`,
    [pendingToken]
  );

  if (!tokenRows.length) {
    res.status(401).json({ success: false, message: "Invalid or expired SSO session. Please log in again." });
    return;
  }

  const pending = tokenRows[0];

  const [userRows]: any = await pool.execute(
    "SELECT phone, email FROM users WHERE id = ? LIMIT 1",
    [pending.user_id]
  );

  if (!userRows.length) {
    res.status(404).json({ success: false, message: "User not found" });
    return;
  }

  let isValid = false;
  if (twoFaMethod === 'email') {
    isValid = await validateVerificationCodeByEmail(userRows[0].email, code);
  } else {
    const phone = userRows[0].phone;
    if (!phone) {
      res.status(400).json({ success: false, message: "No phone number on file. Please use Email 2FA." });
      return;
    }
    isValid = await validateVerificationCode(phone, code);
  }

  if (!isValid) {
    res.status(401).json({ success: false, message: "Invalid verification code" });
    return;
  }

  await pool.execute("DELETE FROM sso_pending_tokens WHERE token = ?", [pendingToken]);

  const access = signAccessToken({
    sub:      String(pending.user_id),
    email:    pending.email,
    username: pending.username,
    role:     pending.role,
  });
  const { token: refresh, jti, expiresAt } = signRefreshToken(String(pending.user_id));

  await pool.execute(
    `INSERT INTO refresh_tokens (jti, user_id, expires_at, user_agent, ip)
     VALUES (?, ?, ?, ?, ?)`,
    [jti, pending.user_id, expiresAt, req.headers["user-agent"] ?? null, req.ip ?? null]
  );

  res.cookie(REFRESH_COOKIE, refresh, cookieOpts(expiresAt, "/"));
  res.cookie(ACCESS_COOKIE,  access,  cookieOpts(new Date(Date.now() + 15 * 60 * 1000)));

  await auditLog({
    action: "sso_login_success",
    actorId: pending.user_id,
    actorRole: pending.role,
    object: "user",
    objectId: String(pending.user_id),
    req,
  });

  res.status(200).json({ success: true });
});


router.post("/auth/sso-2fa/send", twoFaLimiter, async (req: Request, res: Response) => {
  const { pendingToken, twoFaMethod } = req.body;

  if (!pendingToken) {
    res.status(400).json({ success: false, message: "Token is required" });
    return;
  }

  const [tokenRows]: any = await pool.execute(
    `SELECT user_id, email FROM sso_pending_tokens WHERE token = ? AND expires_at > NOW() LIMIT 1`,
    [pendingToken]
  );

  if (!tokenRows.length) {
    res.status(401).json({ success: false, message: "Invalid or expired SSO session" });
    return;
  }

  const [userRows]: any = await pool.execute(
    "SELECT phone, email FROM users WHERE id = ? LIMIT 1",
    [tokenRows[0].user_id]
  );

  if (!userRows.length) {
    res.status(404).json({ success: false, message: "User not found" });
    return;
  }

  const verificationCode = generateVerificationCode();

  if (twoFaMethod === 'email') {
    const email = userRows[0].email;
    await storeVerificationCodeByEmail(email, verificationCode);
    await send2FAEmail(email, verificationCode);
    res.json({ success: true, method: 'email', email });
  } else {
    const phone = userRows[0].phone;
    if (!phone) {
      res.status(400).json({ success: false, message: "No phone number on file. Please use Email instead." });
      return;
    }
    await storeVerificationCode(phone, verificationCode);
    await sendSmsVerificationCode(phone, verificationCode);
    res.json({ success: true, method: 'sms', phoneNumber: phone });
  }
});

router.post("/auth/recovery-codes/generate", requireAuth, async (req, res) => {
  const userId = Number(req.user!.sub);
  const codes = await generateRecoveryCodes(userId);

  await auditLog({
    action: "recovery_codes_generated",
    actorId: userId,
    object: "user",
    objectId: String(userId),
    req,
  });

  res.json({ success: true, codes });
});

router.post("/auth/2fa/resend", async (req: Request, res: Response) => {
  try {
    const { identifier, twoFaMethod } = req.body;

    if (!identifier) {
      return res.status(400).json({ success: false, message: "Identifier required" });
    }

    const [rows]: any = await pool.execute(
      "SELECT * FROM users WHERE email = ? OR username = ? LIMIT 1",
      [identifier, identifier]
    );

    if (!rows.length) {
      return res.status(404).json({ success: false, message: "User not found" });
    }

    const user = rows[0];
    const code = generateVerificationCode();

    if (twoFaMethod === 'email') {
      await storeVerificationCodeByEmail(user.email, code);
      await send2FAEmail(user.email, code);
      return res.status(200).json({
        success: true,
        data: { email: user.email, twoFaMethod: 'email' }
      });
    } else {
      await storeVerificationCode(user.phone, code);
      await sendSmsVerificationCode(user.phone, code);
      return res.status(200).json({
        success: true,
        data: { phoneNumber: user.phone, twoFaMethod: 'sms' }
      });
    }
  } catch (error) {
    console.error("Resend error:", error);
    return res.status(500).json({ success: false, message: "Failed to resend code" });
  }
});


router.post("/forgot-password", passwordResetLimiter, async (req, res) => {
  try {
    const { email } = req.body;
    const hcaptchaToken = req.body['h-captcha-response'];
    const ip = req.ip ?? "";

    if (!email) {
      return res.status(400).json({ success: false, errors: ["Email is required"] });
    }

    const [attemptRows]: any = await pool.query(
      `SELECT COUNT(*) as count FROM audit_logs
       WHERE action = 'password_reset_requested' AND ip_address = ?
       AND created_at > DATE_SUB(NOW(), INTERVAL 10 MINUTE)`,
      [ip]
    );
    const attemptCount = attemptRows[0].count;
    const captchaRequired = attemptCount >= 2;

    if (captchaRequired) {
      if (!hcaptchaToken) {
        return res.status(400).json({
          success: false,
          captchaRequired: true,
          errors: ["Too many attempts. Please complete the CAPTCHA."]
        });
      }
      const captchaPassed = await verifyHCaptcha(hcaptchaToken);
      if (!captchaPassed) {
        return res.status(400).json({
          success: false,
          captchaRequired: true,
          errors: ["CAPTCHA verification failed. Please try again."]
        });
      }
    }

    const [rows]: any = await pool.execute(
      "SELECT id, email, is_verified FROM users WHERE email = ? LIMIT 1",
      [email]
    );

    await auditLog({
      action: "password_reset_requested",
      object: "user",
      requestData: { email },
      req,
    });

    if (!rows || rows.length === 0) {
      return res.status(200).json({
        success: true,
        captchaRequired: attemptCount + 1 >= 2,
        message: "If that email is registered, a reset link has been sent."
      });
    }

    const user = rows[0];

    if (!user.is_verified) {
      return res.status(200).json({
        success: true,
        message: "If that email is registered, a reset link has been sent."
      });
    }

    const rawToken = crypto.randomBytes(32).toString('hex');
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    const expiresAt = new Date(Date.now() + 5 * 60 * 1000);

    await pool.execute(
      "UPDATE password_reset_tokens SET used = 1 WHERE user_id = ? AND used = 0",
      [user.id]
    );

    await pool.execute(
      `INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
       VALUES (?, ?, ?)`,
      [user.id, tokenHash, expiresAt]
    );

    await sendPasswordResetEmail(user.email, rawToken);

    return res.status(200).json({
      success: true,
      captchaRequired: attemptCount + 1 >= 2,
      message: "If that email is registered, a reset link has been sent."
    });

  } catch (error) {
    console.error("forgot-password error:", error);
    return res.status(500).json({ success: false, message: "Internal server error" });
  }
});

router.post("/reset-password", async (req, res) => {
  try {
    const { token, newPassword } = req.body;

    if (!token || !newPassword) {
      return res.status(400).json({ success: false, errors: ["Token and new password are required"] });
    }

    const errors: string[] = [];
    if (newPassword.length < 8) errors.push("Password must be at least 8 characters");
    const hasUpper   = /[A-Z]/.test(newPassword);
    const hasLower   = /[a-z]/.test(newPassword);
    const hasNumber  = /\d/.test(newPassword);
    const hasSpecial = /[@$!%*?&]/.test(newPassword);
    if (!hasUpper || !hasLower || !hasNumber || !hasSpecial) {
      errors.push("Password must include uppercase, lowercase, number, and special character (@$!%*?&)");
    }
    if (errors.length > 0) {
      return res.status(400).json({ success: false, errors });
    }

    try {
      const pwned = await isPasswordPwned(newPassword);
      if (pwned) {
        return res.status(400).json({
          success: false,
          errors: ["This password appeared in a data breach. Please choose a different one."]
        });
      }
    } catch {
    }

    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');

    const [rows]: any = await pool.execute(
      `SELECT * FROM password_reset_tokens
       WHERE token_hash = ? AND used = 0
       LIMIT 1`,
      [tokenHash]
    );

    if (!rows || rows.length === 0) {
      return res.status(400).json({ success: false, errors: ["Invalid or already-used reset link."] });
    }

    const resetToken = rows[0];

    if (new Date() > new Date(resetToken.expires_at)) {
      await pool.execute(
        "UPDATE password_reset_tokens SET used = 1 WHERE id = ?",
        [resetToken.id]
      );
      return res.status(400).json({ success: false, errors: ["This reset link has expired. Please request a new one."] });
    }

    if (resetToken.attempt_count >= 2) {
      await pool.execute(
        "UPDATE password_reset_tokens SET used = 1 WHERE id = ?",
        [resetToken.id]
      );
      return res.status(400).json({
        success: false,
        errors: ["Too many attempts on this reset link. Please request a new one."]
      });
    }

    await pool.execute(
      "UPDATE password_reset_tokens SET attempt_count = attempt_count + 1 WHERE id = ?",
      [resetToken.id]
    );

    const [userRows]: any = await pool.execute(
      "SELECT id, email FROM users WHERE id = ? LIMIT 1",
      [resetToken.user_id]
    );

    if (!userRows || userRows.length === 0) {
      return res.status(400).json({ success: false, errors: ["User not found."] });
    }

    const user = userRows[0];

    const hashedPassword = await hashPassword(newPassword);
    await pool.execute(
      "UPDATE users SET password = ? WHERE id = ?",
      [hashedPassword, user.id]
    );

    await pool.execute(
      "UPDATE password_reset_tokens SET used = 1 WHERE id = ?",
      [resetToken.id]
    );

    await auditLog({
      action: "password_reset_success",
      actorId: user.id,
      object: "user",
      objectId: String(user.id),
      req,
    });

    await sendPasswordResetConfirmationEmail(user.email);

    return res.status(200).json({ success: true, message: "Password changed successfully. You can now log in." });

  } catch (error) {
    console.error("reset-password error:", error);
    return res.status(500).json({ success: false, message: "Internal server error" });
  }
});

router.post("/auth/change-password", requireAuth, async (req, res) => {
  const { currentPassword, newPassword } = req.body;
  const userId = Number(req.user!.sub);

  const [userRows]: any = await pool.execute(
    "SELECT id, password FROM users WHERE id = ? LIMIT 1", [userId]
  );
  if (!userRows.length) return res.status(404).json({ success: false, message: "User not found" });

  const valid = await verifyPassword(currentPassword, userRows[0].password);
  if (!valid) return res.status(401).json({ success: false, errors: ["Current password is incorrect"] });

  const errors: string[] = [];
  if (newPassword.length < 8) errors.push("Minimum 8 characters");
  if (!/[A-Z]/.test(newPassword)) errors.push("Must contain uppercase");
  if (!/[a-z]/.test(newPassword)) errors.push("Must contain lowercase");
  if (!/\d/.test(newPassword)) errors.push("Must contain a number");
  if (!/[@$!%*?&]/.test(newPassword)) errors.push("Must contain a special character");
  if (errors.length) return res.status(400).json({ success: false, errors });

  try {
    const pwned = await isPasswordPwned(newPassword);
    if (pwned) return res.status(400).json({ success: false, errors: ["Password found in a data breach"] });
  } catch {}

  const hashed = await hashPassword(newPassword);
  await pool.execute("UPDATE users SET password = ? WHERE id = ?", [hashed, userId]);

  await pool.execute("UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = ? AND revoked_at IS NULL", [userId]);

  await auditLog({ action: "password_changed", actorId: userId, object: "user", objectId: String(userId), req });

  res.clearCookie('access_token');
  res.clearCookie('refresh_token');
  res.json({ success: true, message: "Password changed. Please log in again." });
});

router.patch('/admin/users/:id/role', requireAuth, requireAdmin, async (req, res) => {
  const { role } = req.body;
  if (!['admin', 'user'].includes(role))
    return res.status(400).json({ message: 'Invalid role' });

  await pool.execute('UPDATE users SET role = ? WHERE id = ?', [role, req.params.id]);
  await auditLog({ action: 'role_changed', actorId: Number(req.user!.sub),
                   object: 'user',     objectId: req.params.id as string, req });
  res.json({ success: true });
});