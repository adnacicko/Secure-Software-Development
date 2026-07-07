import crypto from 'crypto';

export async function checkPasswordPwned(password: string): Promise<number> {
  const sha1 = crypto.createHash('sha1').update(password).digest('hex').toUpperCase();
  const prefix = sha1.slice(0, 5);
  const suffix = sha1.slice(5);

  const response = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`);
  if (!response.ok) throw new Error('HIBP API request failed with status ${response.status}');

  const data = await response.text();
  console.log("Response data:", data);

  const lines = data.split('\n');
  for (const line of lines) {
    const [hashSuffix, countStr] = line.split(':');
    if (hashSuffix.trim() === suffix) {
      return parseInt(countStr.trim(), 10);
    }
  }

  return 0;
}

export async function isPasswordPwned(password: string): Promise<boolean> {
  const count = await checkPasswordPwned(password);
  return count > 0;
}