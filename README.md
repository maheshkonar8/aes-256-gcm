# aes-256-gcm

Authenticated encryption of secrets at rest using AES-256-GCM - for safely storing credentials like database connection strings.

A small, focused demonstration of one idea: a stored secret should be both hidden and tamper-evident. This is the encryption pattern behind [datamint](https://github.com/maheshkonar8/datamint), where customers' MongoDB connection strings must be stored without ever being readable or silently corruptible. This repo extracts that pattern into ~100 lines you can read in five minutes.

## Why AES-256-GCM and not just "encryption"

A database connection string is a live credential - host, username, password for someone else's production database. Storing it in plaintext is a breach waiting to happen. But plain encryption (e.g. AES-CBC) only solves secrecy; it doesn't tell you if the stored value was altered.

GCM is authenticated encryption. On decryption it verifies an authentication tag. If even one byte of the stored ciphertext is changed, decryption fails loudly instead of silently returning corrupted data. You get two guarantees, not one:

- Confidentiality - the secret is unreadable without the key.
- Integrity - tampering is detected and rejected.

## What gets stored

Per secret, three values - all safe to put in the database:

```js
{ ciphertext, iv, authTag }
```

The encryption key is NOT stored alongside them. It lives in the runtime environment (env var / secrets manager). Whoever steals the database does not get the key, and therefore cannot decrypt anything.

## Two rules this code enforces

1. A unique IV per encryption. Reusing an IV with the same key breaks GCM's security entirely, so a fresh random 12-byte IV is generated every time. (You can see in the demo that encrypting the same string twice yields different ciphertext.)
2. A 32-byte key. AES-256 requires a 256-bit key; the code rejects anything else.

## Run it

```bash
npm test     # 8 passing tests
npm run demo # see encryption + tamper detection in action
```

Demo output (abridged):

```
What gets stored (key NOT included):
{ ciphertext: 'efee…', iv: 'ab85…', authTag: '6f89…' }

Decrypting it back:
mongodb+srv://reporter:s3cr3t@cluster0.example.mongodb.net/analytics

Same secret encrypted twice → different ciphertext (unique IV)

Attacker edits the stored ciphertext:
decryption rejected: unable to authenticate data
Tampering is detected - GCM verifies integrity, not just secrecy.
```

## API

```js
const { encrypt, decrypt, generateKey, deriveKey } = require('./src/crypto');

const key = Buffer.from(generateKey(), 'hex');   // 32-byte random key (store in env)

const record = encrypt('my-secret', key);         // → { ciphertext, iv, authTag }
const plain  = decrypt(record, key);              // → 'my-secret'  (throws if tampered)
```

- `generateKey()` - a fresh random 32-byte key, hex-encoded for env-var storage.
- `deriveKey(passphrase, salt)` - derive a 32-byte key from a passphrase via scrypt (used by the demo/tests; prefer a real random key in production).

## What's covered by tests

- Round-trips a secret unchanged
- Same plaintext → different ciphertext each time (unique IV)
- Tampering with the ciphertext is detected
- Tampering with the auth tag is detected
- Wrong key cannot decrypt
- Rejects keys of the wrong length

## Files

```
src/crypto.js       - encrypt / decrypt / key helpers
test/crypto.test.js - 8 tests including tamper detection
demo.js             - runnable walkthrough
```

## Production notes

- Use a real random 32-byte key from a secrets manager, not a passphrase.
- Rotate keys periodically; support decrypting with an old key while re-encrypting with a new one.
- Never log the plaintext or the key; discard the decrypted value from memory as soon as you're done with it.

## Related

- [datamint](https://github.com/maheshkonar8/datamint) - the SaaS this pattern was built for ([live app](https://datamint-web.vercel.app/)).
- [loyalty-ledger](https://github.com/maheshkonar8/loyalty-ledger) - another extracted production pattern: append-only ledgers with derived balances.

Built by [Mahesh Konar](https://mahesh-portfolio-29e.pages.dev) as a focused demonstration of encrypting secrets at rest. MIT licensed.
