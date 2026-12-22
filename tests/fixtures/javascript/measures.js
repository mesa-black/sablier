// Measurement data and display tables: algorithm names as values, never read
// by WebCrypto. None of these lines is cryptography.
window.MEASURES = { "group": "X25519", "kex": "ECDH", "cipher": "AES-GCM", "sig": "Ed25519" };
export const CLASSIC = ['X25519', 'secp256r1', 'secp384r1'];
export const LABELS = { 'RSA-OAEP': 'RSA', 'PBKDF2': 'password stretching', 'ECDSA': 'signature' };
export const row = { algorithm: 'RSA-PSS', mac: "HMAC" };
