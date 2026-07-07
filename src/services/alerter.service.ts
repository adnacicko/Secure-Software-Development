import pool from "../config/db";
import nodemailer from "nodemailer";
import { config } from "../config";

async function sendAlertEmail(subject: string, body: string) {
  const [admins]: any = await pool.execute(
    "SELECT email FROM users WHERE role = 'admin'"
  );
  if (!admins.length) return;

  const transporter = nodemailer.createTransport({
    host: config.smtpHost,
    port: config.smtpPort,
    secure: true,
    auth: { user: config.smtpUser, pass: config.smtpPassword },
  });

  for (const admin of admins) {
    await transporter.sendMail({
      from: config.smtpFrom,
      to: admin.email,
      subject: `[SECURITY ALERT] ${subject}`,
      html: `<h2>${subject}</h2><pre>${body}</pre><p>Time: ${new Date().toISOString()}</p>`,
    });
  }
}

export async function checkAndAlert(ip: string, identifier: string, userId?: number) {
  await checkCredentialStuffing(identifier);
  await checkBruteForce(ip);
}

async function checkCredentialStuffing(identifier: string) {
  const [rows]: any = await pool.execute(
    `SELECT COUNT(*) as count FROM audit_logs
     WHERE action = 'login_failed'
     AND request_data->>'$.identifier' = ?
     AND created_at > DATE_SUB(NOW(), INTERVAL 1 MINUTE)`,
    [identifier]
  );
  if (rows[0].count >= 5) {
    await sendAlertEmail(
      "HIGH — Credential Stuffing Detected",
      `Account: ${identifier}\nFailed attempts in last 1 min: ${rows[0].count}`
    );
  }
}

async function checkBruteForce(ip: string) {
  const [rows]: any = await pool.execute(
    `SELECT COUNT(*) as count FROM audit_logs
     WHERE action = 'login_failed'
     AND ip_address = ?
     AND created_at > DATE_SUB(NOW(), INTERVAL 1 MINUTE)`,
    [ip]
  );
  if (rows[0].count >= 10) {
    await sendAlertEmail(
      "HIGH — Brute Force Detected",
      `IP: ${ip}\nFailed attempts in last 1 min: ${rows[0].count}`
    );
  }
}

export async function alertRefreshTokenReuse(ip: string, userId: number, jti: string) {
  await sendAlertEmail(
    "CRITICAL — Refresh Token Reuse Detected",
    `User ID: ${userId}\nJTI: ${jti}\nIP: ${ip}\nAll sessions for this user have been revoked.`
  );
}

export async function checkCoordinatedAbuse(ip: string) {
  const [rows]: any = await pool.execute(
    `SELECT COUNT(*) as count FROM audit_logs
     WHERE action = 'rate_limit_hit'
     AND ip_address = ?
     AND created_at > DATE_SUB(NOW(), INTERVAL 5 MINUTE)`,
    [ip]
  );
  if (rows[0].count >= 20) {
    await sendAlertEmail(
      "HIGH — Coordinated Abuse Detected",
      `IP: ${ip}\nRate limit hits in last 5 min: ${rows[0].count}`
    );
  }
}

