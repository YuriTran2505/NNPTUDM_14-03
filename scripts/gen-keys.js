const { generateKeyPairSync } = require('crypto');
const fs = require('fs');
const path = require('path');

const dir = path.join(__dirname, '..', 'keys');
if (!fs.existsSync(dir)) fs.mkdirSync(dir);

const priv = path.join(dir, 'private.pem');
const pub = path.join(dir, 'public.pem');

if (!fs.existsSync(priv) || !fs.existsSync(pub)) {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });
  fs.writeFileSync(priv, privateKey);
  fs.writeFileSync(pub, publicKey);
  console.log('Generated keys in', dir);
} else {
  console.log('Keys already exist in', dir);
}
