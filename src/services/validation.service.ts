import { parsePhoneNumberFromString, ParseError } from 'libphonenumber-js/max';
import { promises as dns } from 'dns';
import { isDisposableEmail } from 'disposable-email-domains-js';
import { writeFileSync, readFileSync, existsSync, mkdirSync } from 'fs';
import { join } from 'path';


const DISPOSABLE_URL =
  'https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/master/disposable_email_blocklist.conf';

const blocklistPath = join(process.cwd(), 'temp', 'disposable_email_blocklist.conf');


export interface PhoneValidationResult {
  valid: boolean;
  message: string;
}

export function validateMobileNumber(
  phoneNumber: string,
  countryCode: string = 'BA'
): PhoneValidationResult {
  try {
    const parsed = parsePhoneNumberFromString(phoneNumber, countryCode as any);

    if (parsed && parsed.getType() === 'MOBILE') {
      return { valid: true, message: 'Valid mobile phone number' };
    } else {
      return { valid: false, message: 'Not a valid mobile phone number' };
    }
  } catch (e) {
    if (e instanceof ParseError) {
      return { valid: false, message: e.message };
    }
    throw e;
  }
}


export interface TLDValidationResult {
  valid: boolean;
  message: string;
}

let cachedTLDs: Set<string> | null = null;

async function fetchValidTLDs(): Promise<Set<string>> {
  if (cachedTLDs) return cachedTLDs;

  const response = await fetch('https://data.iana.org/TLD/tlds-alpha-by-domain.txt');
  const text = await response.text();

  cachedTLDs = new Set(
    text
      .split('\n')
      .filter(line => line.length > 0 && !line.startsWith('#'))
      .map(line => line.trim().toLowerCase())
  );

  return cachedTLDs;
}

export async function validateEmailTLD(email: string): Promise<TLDValidationResult> {
  const tld = email.split('.').pop()?.toLowerCase();

  if (!tld) {
    return { valid: false, message: 'Could not extract TLD from email' };
  }

  const validTLDs = await fetchValidTLDs();

  if (validTLDs.has(tld)) {
    return { valid: true, message: `TLD ".${tld}" is valid` };
  } else {
    return { valid: false, message: `TLD ".${tld}" is not a valid domain extension` };
  }
}


export interface MXValidationResult {
  valid: boolean;
  message: string;
}

export async function validateEmailMX(email: string): Promise<MXValidationResult> {
  const domain = email.split('@')[1];

  if (!domain) {
    return { valid: false, message: 'Invalid email format — no domain found' };
  }

  try {
    const mxRecords = await dns.resolveMx(domain);

    if (mxRecords && mxRecords.length > 0) {
      return { valid: true, message: `Domain "${domain}" has valid MX records` };
    } else {
      return { valid: false, message: `Domain "${domain}" has no MX records` };
    }
  } catch (e) {
    if (e instanceof Error) {
      return {
        valid: false,
        message: `DNS lookup failed for "${domain}": ${e.message}`,
      };
    }
    throw e;
  }
}


export interface DisposableValidationResult {
  valid: boolean;
  message: string;
}

export async function updateBlocklist(): Promise<void> {
  const dir = join(process.cwd(), 'temp');
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true });
  }

  const response = await fetch(DISPOSABLE_URL);
  if (!response.ok) throw new Error(`Failed to fetch blocklist: ${response.status}`);

  const text = await response.text();
  writeFileSync(blocklistPath, text, 'utf-8');
  console.log(`Blocklist updated: ${text.split('\n').length} domains`);
}

let cachedBlocklist: Set<string> | null = null;

function loadBlocklist(): Set<string> {
  if (cachedBlocklist) return cachedBlocklist;

  const content = readFileSync(blocklistPath, 'utf-8');
  cachedBlocklist = new Set(
    content
      .split('\n')
      .map(line => line.trim())
      .filter(line => line.length > 0)
  );
  return cachedBlocklist;
}

export function isDisposableEmailAddress(email: string): DisposableValidationResult {
  const disposable = isDisposableEmail(email);

  if (disposable) {
    return { valid: false, message: 'Disposable email addresses are not allowed' };
  }

  if (existsSync(blocklistPath)) {
    const blocklist = loadBlocklist();
    const domain = email.split('@')[1];

    if (domain) {
      const domainParts = domain.split('.');
      for (let i = 0; i < domainParts.length - 1; i++) {
        const candidate = domainParts.slice(i).join('.');
        if (blocklist.has(candidate)) {
          return { valid: false, message: 'Disposable email addresses are not allowed' };
        }
      }
    }
  }

  return { valid: true, message: 'Email domain is acceptable' };
}


export interface FullValidationResult {
  valid: boolean;
  errors: string[];
}

export async function validateRegistrationInput(
  phoneNumber: string,
  email: string
): Promise<FullValidationResult> {
  const errors: string[] = [];

  const phoneResult = validateMobileNumber(phoneNumber, 'BA');
  if (!phoneResult.valid) errors.push(`Phone: ${phoneResult.message}`);

  const tldResult = await validateEmailTLD(email);
  if (!tldResult.valid) errors.push(`Email TLD: ${tldResult.message}`);

  const mxResult = await validateEmailMX(email);
  if (!mxResult.valid) errors.push(`Email MX: ${mxResult.message}`);

  const disposableResult = isDisposableEmailAddress(email);
  if (!disposableResult.valid) errors.push(`Email: ${disposableResult.message}`);

  return {
    valid: errors.length === 0,
    errors,
  };
}