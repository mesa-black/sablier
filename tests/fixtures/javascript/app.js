// A browser app and a small Node service, so that each rule of the JavaScript
// detector has one line to find. createHash('md5') in this comment is nothing.
const enc = new TextEncoder();

export async function seal(key, iv, text) {
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(text));
}

export async function freshKey() {
  return crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
}

export async function stretch(passphrase, salt) {
  const base = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveBits']);
  return crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: 600000, hash: 'SHA-256' }, base, 256);
}

export const fingerprint = (bytes) => crypto.subtle.digest('SHA-256', bytes);
export const legacyId = (bytes) => crypto.subtle.digest(`SHA-1`, bytes);

export async function macKey(raw) {
  return crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
}

export async function wrapForServer(pub, data) {
  return crypto.subtle.encrypt({ name: 'RSA-OAEP' }, pub, data);
}

export const badge = 'AES-256 in your browser'; // a sentence, not a call
