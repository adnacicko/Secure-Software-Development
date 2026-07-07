import pool from '../config/db';
import crypto from 'crypto';
import { hashPassword, verifyPassword } from '../utils/password.util';

export function generateVerificationCode(): string {
  return Math.floor(100000 + Math.random() * 900000).toString();
}

export async function storeVerificationCode(phone: string, code: string): Promise<void> {
  const expires = new Date(Date.now() + 10 * 60 * 1000);
  await pool.execute('DELETE FROM verification_codes WHERE phone = ?', [phone]);
  await pool.execute(
    'INSERT INTO verification_codes (phone, code, expires_at) VALUES (?, ?, ?)',
    [phone, code, expires]
  );
}

export async function storeVerificationCodeByEmail(email: string, code: string): Promise<void> {
  const expires = new Date(Date.now() + 10 * 60 * 1000);
  await pool.execute('DELETE FROM verification_codes WHERE email = ?', [email]);
  await pool.execute(
    'INSERT INTO verification_codes (email, code, expires_at) VALUES (?, ?, ?)',
    [email, code, expires]
  );
}

export async function validateVerificationCode(phone: string, code: string): Promise<boolean> {
  const [rows]: any = await pool.execute(
    'SELECT * FROM verification_codes WHERE phone = ? AND used = FALSE ORDER BY created_at DESC LIMIT 1',
    [phone]
  );
  if (!rows.length) return false;
  const record = rows[0];
  if (new Date() > new Date(record.expires_at)) {
    await pool.execute('DELETE FROM verification_codes WHERE phone = ?', [phone]);
    return false;
  }
  if (record.code === code) {
    await pool.execute('UPDATE verification_codes SET used = TRUE WHERE id = ?', [record.id]);
    return true;
  }
  return false;
}

export async function validateVerificationCodeByEmail(email: string, code: string): Promise<boolean> {
  const [rows]: any = await pool.execute(
    'SELECT * FROM verification_codes WHERE email = ? AND used = FALSE ORDER BY created_at DESC LIMIT 1',
    [email]
  );
  if (!rows.length) return false;
  const record = rows[0];
  if (new Date() > new Date(record.expires_at)) {
    await pool.execute('DELETE FROM verification_codes WHERE email = ?', [email]);
    return false;
  }
  if (record.code === code) {
    await pool.execute('UPDATE verification_codes SET used = TRUE WHERE id = ?', [record.id]);
    return true;
  }
  return false;
}


export async function generateRecoveryCodes(userId: number): Promise<string[]> {
  await pool.execute('DELETE FROM recovery_codes WHERE user_id = ?', [userId]);

  const plainCodes: string[] = [];

  for (let i = 0; i < 8; i++) {
    const plain = crypto.randomBytes(5).toString('hex').toUpperCase(); 
    const formatted = plain.slice(0, 5) + '-' + plain.slice(5);        
    const hashed = await hashPassword(formatted);
    await pool.execute(
      'INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)',
      [userId, hashed]
    );
    plainCodes.push(formatted);
  }

  return plainCodes;
}

export async function validateRecoveryCode(userId: number, inputCode: string): Promise<boolean> {
  const [rows]: any = await pool.execute(
    'SELECT id, code_hash FROM recovery_codes WHERE user_id = ? AND used_at IS NULL',
    [userId]
  );

  for (const row of rows) {
    const match = await verifyPassword(inputCode, row.code_hash);
    if (match) {
      await pool.execute(
        'UPDATE recovery_codes SET used_at = NOW() WHERE id = ?',
        [row.id]
      );
      return true;
    }
  }

  return false;
}