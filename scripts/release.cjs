// Run from the corresponding repo. Verify with a trusted copy of this tool and public key.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const os = require('node:os');
const { name } = require('../package.json');
const backend = name === 'web-prog-assignment';
const project = backend ? 'album-api' : 'album-ui';
const root = path.resolve(__dirname, '..');
const output = backend ? 'build' : 'dist/frontend2025-elainplva/browser';
const home = path.join(os.homedir(), '.album-ssd-signing', project);
const privateFile = path.join(home, 'private.pem');
const publicFile = path.join(home, 'public.pem');
const manifest = path.join(root, 'release-manifest.json');
const signature = manifest + '.sig';

function keys() {
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  if (fs.existsSync(privateFile) || fs.existsSync(publicFile))
    throw Error('Existing key files preserved.');
  const pair = crypto.generateKeyPairSync('rsa', {
    modulusLength: 3072,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  fs.writeFileSync(privateFile, pair.privateKey, { flag: 'wx', mode: 0o600 });
  fs.writeFileSync(publicFile, pair.publicKey, { flag: 'wx' });
  console.log('Local demonstration key created. Keep the private key outside Git.');
  console.log('Trusted public key', publicFile);
}

function snapshot() {
  const files = [];
  function add(relative) {
    const file = path.join(root, relative);
    const stat = fs.lstatSync(file);
    if (stat.isSymbolicLink()) throw Error('Unexpected symbolic link');

    if (stat.isDirectory()) {for (const entry of fs.readdirSync(file).sort()) add(relative + '/' + entry);
    } else if (stat.isFile()) {
      const hash = crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
      files.push({ path: relative, sha256: hash });
    } else throw Error('Unsupported file');
  }
  add(output);
  if (!files.some((f) => f.path === output + (backend ? '/server.js' : '/index.html')))
    throw Error('Build first');
  add('package.json');
  add('package-lock.json');
  return Buffer.from(JSON.stringify({ project, files }, null, 2) + '\n');
}
function options(file) {
  return {
    key: fs.readFileSync(file),
    padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
    saltLength: 32,
  };
}
function verify() {
  const signed = fs.readFileSync(manifest);
  const trusted = process.env.SSD_TRUSTED_PUBLIC_KEY || publicFile;
  if (!crypto.verify('sha256', signed, options(trusted), fs.readFileSync(signature)))
    throw Error('Signature verification failed');
  if (!snapshot().equals(signed)) throw Error('Release contents changed since signing');
  console.log(project, 'signature and release files verified');
}
try {
  switch (process.argv[2]) {
    case 'keygen':
      keys();
      break;
    case 'sign': {
      const bytes = snapshot();
      const signed = crypto.sign('sha256', bytes, options(privateFile));
      fs.writeFileSync(manifest, bytes);
      fs.writeFileSync(signature, signed);
      verify();
      break;
    }
    case 'verify':
      verify();
      break;
    default:
      throw Error('Expected keygen, sign or verify');
  }
} catch (err) {
  console.error('Release check failed:', err.code || err.message);
  process.exitCode = 1;
}
