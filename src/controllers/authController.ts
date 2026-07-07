import { Request, Response } from 'express';
import { hashPassword } from '../utils/password.util';
import { isPasswordPwned } from '../services/hibp.service';
import pool from '../config/db';
import { setupTOTP, verifyTOTP } from '../services/totpService';
import { validateRegistrationInput } from '../services/validation.service';
import { getGoogleAuthUrl, getGoogleUserInfo, getGithubAuthUrl, getGithubUserInfo, issuedStates } from "../services/ssoService";
import { auditLog } from "../services/audit.service";
import { ResultSetHeader } from 'mysql2';
import crypto from 'crypto';
import { signAccessToken } from '../services/session.service';
import { config } from "../config";

async function registerUser(username: string, password: string, email: string, phone: string) {
  const pwned = await isPasswordPwned(password);
  if (pwned) {
    throw new Error('This password has appeared in a data breach. Please choose another.');
  }
  const hashed = await hashPassword(password);
  await pool.execute(
    'INSERT INTO users (username, password, email, phone, auth_provider) VALUES (?, ?, ?, ?, ?)',
    [username, hashed, email, phone, 'local']
  );
}

export async function register(req: Request, res: Response) {
  try {
    const { username, password, email, phone } = req.body;
    if (!username || !password || !email || !phone) {
      return res.status(400).json({ message: 'All fields are required: username, password, email, phone' });
    }
    const validation = await validateRegistrationInput(phone, email);
    if (!validation.valid) {
      return res.status(400).json({ message: 'Validation failed', errors: validation.errors });
    }
    await registerUser(username, password, email, phone);
    return res.status(201).json({ message: 'User registered successfully' });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return res.status(500).json({ message });
  }
}

export async function setup2FA(req: Request, res: Response) {
  try {
    const { email } = req.body;
    if (!email) return res.status(400).json({ message: 'Email is required' });
    const { qrCode } = await setupTOTP(email);
    return res.status(200).json({ message: 'Scan this QR code with Google Authenticator or Authy', qrCode });
  } catch (error) {
    return res.status(500).json({ message: 'Setup failed', error });
  }
}

export async function verify2FA(req: Request, res: Response) {
  try {
    const { email, token } = req.body;
    if (!email || !token) return res.status(400).json({ message: 'Email and token are required' });
    const isValid = await verifyTOTP(email, token);
    if (isValid) {
      await pool.execute('UPDATE users SET is_2fa_enabled = TRUE WHERE email = ?', [email]);
      const [userRows]: any = await pool.execute(
        'SELECT id, role FROM users WHERE email = ? LIMIT 1', [email]
      );
      if (userRows.length) {
        const user = userRows[0];
        const accessToken = signAccessToken({
          sub: String(user.id),
          email: user.email,
          username: user.username,
          role: user.role
        });        
        res.cookie('access_token', accessToken, { httpOnly: true, secure: true, sameSite: 'strict' });
      }
      return res.status(200).json({ message: 'Token valid' });
    } else {
      return res.status(401).json({ message: 'Invalid or expired token' });
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    console.error('2FA verify error:', message);
    return res.status(500).json({ message: 'Verification failed', error: message });
  }
}

export default registerUser;

const FRONT_URL = `${config.appUrl}/front/sso-result.html`;

export async function googleLogin(_req: Request, res: Response) {
  const authUrl = getGoogleAuthUrl();
  res.json({ authUrl });
}

export async function googleCallback(req: Request, res: Response) {
  const code = req.query.code as string | undefined;
  if (!code) return res.redirect(`${FRONT_URL}?status=error&reason=missing_code`);

  try {
    const { email, firstName, lastName } = await getGoogleUserInfo(code);

    if (!email) {
      return res.redirect(`${FRONT_URL}?status=error&reason=no_email`);
    }

    let [rows]: any = await pool.execute(
      'SELECT id, email, username, role, is_blocked, auth_provider FROM users WHERE email = ? LIMIT 1',
      [email]
    );

    let userId: number;
    let userRole: string;
    let username: string;

    if (rows.length > 0) {
      const user = rows[0];
      if (user.is_blocked) {
        return res.redirect(`${FRONT_URL}?status=denied&reason=account_blocked&email=${encodeURIComponent(email)}`);
      }

      if (user.auth_provider === 'local') {
        return res.redirect(`${FRONT_URL}?status=error&reason=account_exists_with_password`);
      }

      if (user.auth_provider !== 'google') {
        return res.redirect(`${FRONT_URL}?status=error&reason=wrong_provider`);
      }

      userId = user.id;
      userRole = user.role;
      username = user.username;

    } else {
      const fullName = `${firstName} ${lastName}`.trim();
      const generatedUsername = `google_${email.split('@')[0]}_${Date.now()}`;
      const randomPassword = await hashPassword(Math.random().toString(36));
      
      const [result] = await pool.execute<ResultSetHeader>(
        `INSERT INTO users (fullName, username, email, password, is_verified, phone, role, auth_provider)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        [fullName, generatedUsername, email, randomPassword, true, '', 'user', 'google']
      );
      userId = result.insertId;
      userRole = 'user';
      username = generatedUsername;
    }

    const pendingToken = crypto.randomBytes(32).toString('hex');
    const pendingExpires = new Date(Date.now() + 10 * 60 * 1000); 

    await pool.execute(
      `INSERT INTO sso_pending_tokens (token, user_id, email, username, role, expires_at)
      VALUES (?, ?, ?, ?, ?, ?)`,
      [pendingToken, userId, email, username, userRole, pendingExpires]
    );


    await auditLog({
      action: "sso_2fa_required",
      actorId: userId,
      actorRole: userRole,
      object: "user",
      objectId: String(userId),
      requestData: { provider: "google" },
      req,
    });

    res.redirect(`${FRONT_URL}?status=2fa_required&token=${pendingToken}`);
  } catch (err) {
    console.error("Google callback error:", err);
    res.redirect(`${FRONT_URL}?status=error&reason=oauth_failed`);
  }
}

export async function githubLogin(_req: Request, res: Response) {
  const authUrl = getGithubAuthUrl();
  res.json({ authUrl });
}

export async function githubCallback(req: Request, res: Response) {
  const code = req.query.code as string | undefined;
  const state = req.query.state as string | undefined;

  if (!state || !issuedStates.has(state)) {
    return res.redirect(`${FRONT_URL}?provider=github&status=error&reason=bad_state`);
  }
  issuedStates.delete(state);

  if (!code) return res.redirect(`${FRONT_URL}?provider=github&status=error&reason=missing_code`);

  try {
    const { email, firstName, lastName } = await getGithubUserInfo(code);

    if (!email) {
      return res.redirect(`${FRONT_URL}?provider=github&status=error&reason=no_email`);
    }

    let [rows]: any = await pool.execute(
      'SELECT id, email, username, role, is_blocked FROM users WHERE email = ? LIMIT 1',
      [email]
    );

    let userId: number;
    let userRole: string;
    let username: string;

    if (rows.length > 0) {
      const user = rows[0];
      if (user.is_blocked) {
        return res.redirect(`${FRONT_URL}?provider=github&status=denied&reason=account_blocked&email=${encodeURIComponent(email)}`);
      }

      if (user.auth_provider === 'local') {
        return res.redirect(`${FRONT_URL}?provider=github&status=error&reason=account_exists_with_password`);
      }

      if (user.auth_provider !== 'github') {
        return res.redirect(`${FRONT_URL}?provider=github&status=error&reason=wrong_provider`);
      }

      userId = user.id;
      userRole = user.role;
      username = user.username;


    } else {
      const fullName = `${firstName} ${lastName}`.trim();
      const generatedUsername = `github_${email.split('@')[0]}_${Date.now()}`;
      const randomPassword = await hashPassword(Math.random().toString(36));
      
      const [result] = await pool.execute<ResultSetHeader>(
        `INSERT INTO users (fullName, username, email, password, is_verified, phone, role, auth_provider)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        [fullName, generatedUsername, email, randomPassword, true, '', 'user', 'github']
      );
      userId = result.insertId;
      userRole = 'user';
      username = generatedUsername;
    }

    const pendingToken = crypto.randomBytes(32).toString('hex');
    const pendingExpires = new Date(Date.now() + 10 * 60 * 1000); 

    await pool.execute(
      `INSERT INTO sso_pending_tokens (token, user_id, email, username, role, expires_at)
      VALUES (?, ?, ?, ?, ?, ?)`,
      [pendingToken, userId, email, username, userRole, pendingExpires]
    );

    await auditLog({
      action: "sso_2fa_required",
      actorId: userId,
      actorRole: userRole,
      object: "user",
      objectId: String(userId),
      requestData: { provider: "github" },
      req,
    });

    res.redirect(`${FRONT_URL}?status=2fa_required&token=${pendingToken}`);
  } catch (err) {
    console.error("GitHub callback error:", err);
    res.redirect(`${FRONT_URL}?provider=github&status=error`);
  }
}