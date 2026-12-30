// Small offline teaching blocklist. No credentials leave the server for screening.
const blocked = new Set([
  'passwordpassword',
  'password123456789',
  'password12345678',
  'iloveyouiloveyou',
  'qwertyuiopasdfghjkl',
  'letmeinletmeinletmein',
  '123456789012345',
  '1234567890123456',
  '12345678901234567890',
  'adminadminadmin',
  'correcthorsebatterystaple',
]);

export function allowedPassword(value: string) {
  // Normalise only for screening. Argon2 always receives the original passphrase.
  const text = value
    .normalize('NFKC')
    .toLowerCase()
    .replace(/[^\p{L}\p{N}]/gu, '');
  return !blocked.has(text) && new Set(Array.from(value.trim())).size > 1;
}
