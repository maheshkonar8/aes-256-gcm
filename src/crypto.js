'use strict';

const crypto = require('crypto');

/**
 * Authenticated encryption of secrets using AES-256-GCM.
 *
 * Use case: storing a credential (e.g. a database connection string) at rest
 * so that it is both HIDDEN and TAMPER-EVIDENT. GCM is "authenticated
 * encryption" — on decryption it verifies an authentication tag, so any
 * modification of the stored ciphertext is detected and rejected rather than
 * silently producing garbage.
 *
 * What gets stored per secret: { ciphertext, iv, authTag }. All three are
 * required to decrypt. The encryption KEY is NOT stored alongside them — it
 * lives in the runtime environment (env var / secrets manager).
 */

const ALGORITHM = 'aes-256-gcm';
const KEY_BYTES = 32; // AES-256 → 256-bit key
const IV_BYTES = 12;  // 96-bit IV is the recommended size for GCM

/**
 * Derive a 32-byte key from a human passphrase using scrypt.
 * In production you'd pass a real random 32-byte key from a secrets manager;
 * this helper exists so the demo/tests can run from a passphrase.
 * @param {string} passphrase
 * @param {Buffer} salt
 * @returns {Buffer} 32-byte key
 */
function deriveKey(passphrase, salt) {
  return crypto.scryptSync(passphrase, salt, KEY_BYTES);
}

/**
 * Generate a fresh random 32-byte key (hex-encoded for storage in env vars).
 */
function generateKey() {
  return crypto.randomBytes(KEY_BYTES).toString('hex');
}

/**
 * Encrypt a plaintext string.
 * @param {string} plaintext  the secret to protect
 * @param {Buffer} key        32-byte key
 * @returns {{ciphertext: string, iv: string, authTag: string}} all hex-encoded
 */
function encrypt(plaintext, key) {
  assertKey(key);
  // A UNIQUE IV per encryption is mandatory for GCM. Reusing an IV with the
  // same key is catastrophic — it breaks the security of the cipher.
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);

  const ciphertext = Buffer.concat([
    cipher.update(plaintext, 'utf8'),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag(); // must be read AFTER final()

  return {
    ciphertext: ciphertext.toString('hex'),
    iv: iv.toString('hex'),
    authTag: authTag.toString('hex'),
  };
}

/**
 * Decrypt a record produced by encrypt(). Throws if the data or auth tag has
 * been tampered with.
 * @param {{ciphertext: string, iv: string, authTag: string}} record
 * @param {Buffer} key  the same 32-byte key used to encrypt
 * @returns {string} the original plaintext
 */
function decrypt(record, key) {
  assertKey(key);
  const { ciphertext, iv, authTag } = record;
  const decipher = crypto.createDecipheriv(
    ALGORITHM,
    key,
    Buffer.from(iv, 'hex'),
  );
  // Setting the auth tag is what makes decryption verify integrity.
  decipher.setAuthTag(Buffer.from(authTag, 'hex'));

  // If the ciphertext or tag was altered, final() throws here.
  return Buffer.concat([
    decipher.update(Buffer.from(ciphertext, 'hex')),
    decipher.final(),
  ]).toString('utf8');
}

function assertKey(key) {
  if (!Buffer.isBuffer(key) || key.length !== KEY_BYTES) {
    throw new Error(`key must be a ${KEY_BYTES}-byte Buffer`);
  }
}

module.exports = { encrypt, decrypt, deriveKey, generateKey, KEY_BYTES, IV_BYTES };
