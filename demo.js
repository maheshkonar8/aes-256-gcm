'use strict';

const { encrypt, decrypt, generateKey } = require('./src/crypto');

// In production this key comes from an env var / secrets manager — never the DB.
const key = Buffer.from(generateKey(), 'hex');

const connectionString =
  'mongodb+srv://reporter:s3cr3t@cluster0.example.mongodb.net/analytics';

console.log('— Encrypting a database connection string —');
const stored = encrypt(connectionString, key);
console.log('What gets stored in the database (key NOT included):');
console.log(stored);

console.log('\n— Decrypting it back when we need to connect —');
console.log(decrypt(stored, key));

console.log('\n— Same secret, encrypted twice → different ciphertext (unique IV) —');
console.log('attempt 1 iv:', encrypt(connectionString, key).iv);
console.log('attempt 2 iv:', encrypt(connectionString, key).iv);

console.log('\n— What happens if an attacker edits the stored ciphertext —');
const bytes = Buffer.from(stored.ciphertext, 'hex');
bytes[0] ^= 0xff; // flip one byte
const tampered = { ...stored, ciphertext: bytes.toString('hex') };
try {
  decrypt(tampered, key);
} catch (e) {
  console.log('decryption rejected:', e.message || 'authentication failed');
}
console.log('\nTampering is detected — GCM verifies integrity, not just secrecy.');
