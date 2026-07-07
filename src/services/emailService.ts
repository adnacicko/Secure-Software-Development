import nodemailer from 'nodemailer';
import { config } from '../config';

export async function sendVerificationEmail(
  toEmail: string,
  token: string
): Promise<void> {
  const transporter = nodemailer.createTransport({
    host: config.smtpHost,
    port: config.smtpPort,
    secure: true,
    auth: {
      user: config.smtpUser,
      pass: config.smtpPassword,
    },
  });

  const link = `${config.appUrl}/ibu-sssd/api/verify-email?token=${token}`;

  await transporter.sendMail({
    from: config.smtpFrom,
    to: toEmail,
    subject: 'Verify your email address',
    text: `Click this link to verify your email (expires in 15 minutes): ${link}`,
    html: `
      <h2>Email Verification</h2>
      <p>Click the button below to verify your email address.</p>
      <p>This link expires in <strong>15 minutes</strong> and can only be used once.</p>
      <a href="${link}" style="padding:10px 20px;background:#4F46E5;color:white;border-radius:5px;text-decoration:none;">
        Verify Email
      </a>
      <p>If you did not register, ignore this email.</p>
    `,
  });
}


export async function send2FAEmail(email: string, code: string): Promise<void> {
  if (!email) throw new Error(`send2FAEmail called with empty recipient`);
  const transporter = nodemailer.createTransport({
    host: config.smtpHost,
    port: config.smtpPort,
    secure: true,
    auth: {
      user: config.smtpUser,
      pass: config.smtpPassword,
    },
  });

  await transporter.sendMail({
    from: config.smtpFrom,
    to: email,
    subject: 'Your verification code',
    text: `Your verification code is: ${code}. It expires in 10 minutes.`,
    html: `
      <div style="font-family: sans-serif; max-width: 400px; margin: 0 auto;">
        <h2 style="color: #6366f1;">Two-Factor Authentication</h2>
        <p>Your verification code is:</p>
        <div style="font-size: 2rem; font-weight: bold; letter-spacing: 0.3em;
                    background: #f1f5f9; padding: 1rem; text-align: center;
                    border-radius: 8px; margin: 1rem 0; color: #0f172a;">
          ${code}
        </div>
        <p style="color: #64748b; font-size: 0.9rem;">
          This code expires in 10 minutes. Do not share it with anyone.
        </p>
      </div>
    `,
  });
}


export async function sendPasswordResetEmail(
  toEmail: string,
  rawToken: string
): Promise<void> {
  const transporter = nodemailer.createTransport({
    host: config.smtpHost,
    port: config.smtpPort,
    secure: true,
    auth: { user: config.smtpUser, pass: config.smtpPassword },
  });

  const link = `${config.appUrl}/front/reset-password.html?token=${rawToken}`;

  await transporter.sendMail({
    from: config.smtpFrom,
    to: toEmail,
    subject: 'Reset your password',
    html: `
      <h2>Password Reset Request</h2>
      <p>Click the button below to reset your password.</p>
      <p>This link expires in <strong>5 minutes</strong> and can only be used once.</p>
      <a href="${link}" style="padding:10px 20px;background:#4F46E5;color:white;border-radius:5px;text-decoration:none;">
        Reset Password
      </a>
      <p>If you did not request a reset, ignore this email.</p>
    `,
  });
}

export async function sendPasswordResetConfirmationEmail(
  toEmail: string
): Promise<void> {
  const transporter = nodemailer.createTransport({
    host: config.smtpHost,
    port: config.smtpPort,
    secure: true,
    auth: { user: config.smtpUser, pass: config.smtpPassword },
  });

  await transporter.sendMail({
    from: config.smtpFrom,
    to: toEmail,
    subject: 'Your password has been changed',
    html: `
      <h2>Password Changed</h2>
      <p>Your password was successfully changed. If you did not do this, contact support immediately.</p>
    `,
  });
}


