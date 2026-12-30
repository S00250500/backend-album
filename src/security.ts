import 'dotenv/config';
import { createCipheriv, createDecipheriv, createHmac, randomBytes } from 'node:crypto';

function readKey(name: string) {
  const value = process.env[name] ?? '';
  if (!/^[a-f0-9]{64}$/i.test(value)) throw Error('Missing or invalid ' + name);
  return Buffer.from(value, 'hex');
}
export const signingKey = readKey('JWT_SECRET');
const encryptionKey = readKey('PII_KEY');
const lookupKey = readKey('LOOKUP_KEY');

if (encryptionKey.equals(signingKey) || lookupKey.equals(signingKey) || encryptionKey.equals(lookupKey)) {
  throw Error('Generate independent keys');
}

export interface EncryptedField {
  iv: string;
  data: string;
  tag: string;
}

// A keyed index permits exact login lookup without storing the address in clear text.
export function emailIndex(email: string) {
  return createHmac('sha256', lookupKey).update(email.trim().toLowerCase()).digest('hex');
}

// Use a fresh IV for each value. The context binds it to one account and field.
export function seal(text: string, context: string): EncryptedField {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', encryptionKey, iv);
  cipher.setAAD(Buffer.from(context));
  // Clear this temporary copy after use. JavaScript strings cannot be wiped.
  const plain = Buffer.from(text);
  try {
    const data = Buffer.concat([cipher.update(plain), cipher.final()]);
    return {
      iv: iv.toString('base64'),
      data: data.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'),
    };
  } finally {
    plain.fill(0);
  }
}

export function open(box: EncryptedField, context: string) {
  const cipher = createDecipheriv('aes-256-gcm', encryptionKey, Buffer.from(box.iv, 'base64'), {
    authTagLength: 16,
  });
  cipher.setAAD(Buffer.from(context));
  cipher.setAuthTag(Buffer.from(box.tag, 'base64'));
  const plain = cipher.update(Buffer.from(box.data, 'base64'));
  try {
    cipher.final(); // Authenticate before releasing any text.
    return plain.toString();
  } finally {
    plain.fill(0);
  }
}
