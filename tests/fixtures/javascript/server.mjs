import { createHash, createCipheriv, generateKeyPairSync } from 'node:crypto';

export const etag = (body) => createHash('md5').update(body).digest('hex');
export const box = (key, iv) => createCipheriv('aes-256-gcm', key, iv);
export const { publicKey, privateKey } = generateKeyPairSync('ed25519');
