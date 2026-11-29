'use strict';

const crypto = require('crypto');
const { promisify } = require('util');

const scryptAsync = promisify(crypto.scrypt);

const ALGO = 'aes-256-gcm';
const FORMAT_VERSION = 1;
const IV_LEN = 12;
const TAG_LEN = 16;
const KEY_LEN = 32;

// OWASP-listed scrypt parameters for password storage.
const PW = { N: 2 ** 15, r: 8, p: 3 };
const SCRYPT_MAXMEM = 64 * 1024 * 1024;

const randomKey = () => crypto.randomBytes(KEY_LEN);
const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString('base64url');

// Run once at startup (and on key rotation) to turn the master secret into a
// key-encryption key.
function deriveKek(masterKey, salt) {
  return crypto.scryptSync(masterKey, salt, KEY_LEN, { N: 2 ** 15, r: 8, p: 1, maxmem: SCRYPT_MAXMEM });
}

// Authenticated encryption. `aad` binds the ciphertext to the row it belongs
// to, so a value copied to another tenant/module/key fails to decrypt.
// Layout: version (1B) | iv (12B) | tag (16B) | ciphertext
function seal(key, plaintext, aad) {
  const iv = crypto.randomBytes(IV_LEN);
  const cipher = crypto.createCipheriv(ALGO, key, iv, { authTagLength: TAG_LEN });
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([Buffer.from([FORMAT_VERSION]), iv, cipher.getAuthTag(), body]);
}

function open(key, sealed, aad) {
  if (sealed.length < 1 + IV_LEN + TAG_LEN || sealed[0] !== FORMAT_VERSION) {
    throw new Error('Unrecognised ciphertext');
  }
  const iv = sealed.subarray(1, 1 + IV_LEN);
  const tag = sealed.subarray(1 + IV_LEN, 1 + IV_LEN + TAG_LEN);
  const decipher = crypto.createDecipheriv(ALGO, key, iv, { authTagLength: TAG_LEN });
  decipher.setAAD(Buffer.from(aad, 'utf8'));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(sealed.subarray(1 + IV_LEN + TAG_LEN)), decipher.final()]);
}

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = await scryptAsync(password, salt, KEY_LEN, { ...PW, maxmem: SCRYPT_MAXMEM });
  return ['scrypt', PW.N, PW.r, PW.p, salt.toString('base64'), hash.toString('base64')].join('$');
}

async function verifyPassword(password, stored) {
  const [scheme, N, r, p, salt, hash] = stored.split('$');
  if (scheme !== 'scrypt') return false;
  const expected = Buffer.from(hash, 'base64');
  const actual = await scryptAsync(password, Buffer.from(salt, 'base64'), expected.length, {
    N: Number(N), r: Number(r), p: Number(p), maxmem: SCRYPT_MAXMEM,
  });
  return crypto.timingSafeEqual(actual, expected);
}

// Keyed hash for high-entropy tokens (API tokens, session ids).
const hmac = (key, value) => crypto.createHmac('sha256', key).update(value).digest();

// A response body encrypted for one application, for callers that cannot rely on
// TLS. `context` ties it to the request it answers, so it cannot be replayed as
// the answer to a different one. Clients decrypt this format.
function encryptResponse(key, context, text) {
  const iv = crypto.randomBytes(IV_LEN);
  const cipher = crypto.createCipheriv(ALGO, key, iv, { authTagLength: TAG_LEN });
  cipher.setAAD(Buffer.from(context, 'utf8'));
  const data = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
  return {
    encrypted: true,
    alg: 'A256GCM',
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    data: data.toString('base64'),
  };
}

const RESPONSE_KEY_PREFIX = 'cfgk_';
const formatResponseKey = (key) => `${RESPONSE_KEY_PREFIX}${key.toString('base64url')}`;

function safeEqual(a, b) {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

module.exports = {
  randomKey, randomToken, deriveKek, seal, open, hashPassword, verifyPassword, hmac, safeEqual,
  encryptResponse, formatResponseKey,
};
