'use strict';

const { test } = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const { encrypt, decrypt, deriveKey, generateKey, KEY_BYTES } = require('../src/crypto');

const SECRET = 'mongodb+srv://user:p@ssw0rd@cluster0.example.mongodb.net/db';
const key = deriveKey('correct horse battery staple', Buffer.from('fixed-salt-demo'));

test('round-trips a secret unchanged', () => {
  const enc = encrypt(SECRET, key);
  assert.strictEqual(decrypt(enc, key), SECRET);
});

test('produces ciphertext, iv, and authTag', () => {
  const enc = encrypt(SECRET, key);
  assert.ok(enc.ciphertext && enc.iv && enc.authTag);
  // Ciphertext is not the plaintext.
  assert.notStrictEqual(enc.ciphertext, Buffer.from(SECRET).toString('hex'));
});

test('same plaintext encrypts differently each time (unique IV)', () => {
  const a = encrypt(SECRET, key);
  const b = encrypt(SECRET, key);
  assert.notStrictEqual(a.iv, b.iv);
  assert.notStrictEqual(a.ciphertext, b.ciphertext);
  // ...but both still decrypt to the same secret.
  assert.strictEqual(decrypt(a, key), SECRET);
  assert.strictEqual(decrypt(b, key), SECRET);
});

test('tampering with the ciphertext is detected', () => {
  const enc = encrypt(SECRET, key);
  // Flip one byte of the ciphertext.
  const bytes = Buffer.from(enc.ciphertext, 'hex');
  bytes[0] ^= 0xff;
  const tampered = { ...enc, ciphertext: bytes.toString('hex') };
  assert.throws(() => decrypt(tampered, key));
});

test('tampering with the auth tag is detected', () => {
  const enc = encrypt(SECRET, key);
  const tag = Buffer.from(enc.authTag, 'hex');
  tag[0] ^= 0xff;
  assert.throws(() => decrypt({ ...enc, authTag: tag.toString('hex') }, key));
});

test('wrong key cannot decrypt', () => {
  const enc = encrypt(SECRET, key);
  const wrongKey = deriveKey('a different passphrase', Buffer.from('fixed-salt-demo'));
  assert.throws(() => decrypt(enc, wrongKey));
});

test('generateKey returns a usable 32-byte key', () => {
  const hex = generateKey();
  const k = Buffer.from(hex, 'hex');
  assert.strictEqual(k.length, KEY_BYTES);
  const enc = encrypt(SECRET, k);
  assert.strictEqual(decrypt(enc, k), SECRET);
});

test('rejects a key of the wrong length', () => {
  assert.throws(() => encrypt(SECRET, crypto.randomBytes(16)), /32-byte/);
});
