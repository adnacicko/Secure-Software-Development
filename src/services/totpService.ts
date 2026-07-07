import { generateSecret, generateURI, verify } from 'otplib';
import qrcode from 'qrcode';
import pool from '../config/db';

export async function setupTOTP(userEmail: string): Promise<{ qrCode: string }> {
  const secret = generateSecret();

  const otpAuthUri = generateURI({
    secret,
    label: userEmail,
    issuer: 'SSSD Lab Demo App'
  });

  await pool.execute(
    'UPDATE users SET totp_secret = ? WHERE email = ?',
    [secret, userEmail]
  );


  const qrCode = await qrcode.toDataURL(otpAuthUri);

  return { qrCode };
}

export async function verifyTOTP(userEmail: string, token: string): Promise<boolean> {
  const [rows]: any = await pool.execute(
    'SELECT totp_secret FROM users WHERE email = ?',
    [userEmail]
  );

  if (!rows.length || !rows[0].totp_secret) {
    throw new Error('No TOTP secret found for this user');
  }

  const secret = rows[0].totp_secret;
  const isValid = await verify({ secret, token });
  return Boolean(isValid);
}


