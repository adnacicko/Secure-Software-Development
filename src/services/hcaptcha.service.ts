import { config } from '../config';

export async function verifyHCaptcha(token: string): Promise<boolean> {
  try {
    const params = new URLSearchParams({
      secret: config.hcaptchaSecret,
      response: token,
    });

    const response = await fetch('https://hcaptcha.com/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: params.toString(),
    });

    const data = await response.json() as { success: boolean };    return data.success === true;
  } catch {
    return false;
  }
}