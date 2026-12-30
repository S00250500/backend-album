require('dotenv').config({ quiet: true });
const { test, after, before } = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const request = require('supertest');
const key = () => randomBytes(32).toString('hex');
Object.assign(process.env, {
  JWT_SECRET: key(),
  LOOKUP_KEY: key(),
  PII_KEY: key(),
  DB_NAME: 'AlbumSSD_test_' + key().slice(0, 16),
  DB_CONN_STRING: process.env.TEST_MONGO_URI || 'mongodb://127.0.0.1:27017',
  LASTFM_API_KEY: '',
});
const { app } = require('../build/index');
const { collections, initDb, closeDb } = require('../build/database');
const { seal, open, emailIndex } = require('../build/security');
const api = request(app);
const alice = {
  name: 'Alice Test',
  phonenumber: '0123456789',
  email: 'alice@example.test',
  dob: '2000-01-01',
  password: key(),
};
const bob = { ...alice, name: 'Bob Test', email: 'bob@example.test' };
const login = (u) => api.post('/api/v1/auth').send({ email: u.email, password: u.password });
const album = {
  title: 'Green. Blue',
  artist: 'Example',
  acquiredDate: new Date().toISOString(),
  isBorrowed: false,
};
const base = '/api/v1/albums';
const users = '/api/v1/users';
let a, b, id;
before(async () => {
  await initDb();
});
after(async () => {
  try {
    for (const c of Object.values(collections)) {
      if (/^AlbumSSD_test_[0-9a-f]{16}$/.test(c.dbName)) await c.drop().catch(() => {});
    }
  } finally {
    await closeDb();
  }
});
test('PII uses fresh IVs, rejects substitution and altered tags', () => {
  const x = seal('Test', 'one'),
    y = seal('Test', 'one');
  assert.notEqual(x.iv, y.iv);
  assert.throws(() => open(x, 'two'));
  assert.throws(() => open({ ...x, tag: Buffer.alloc(16).toString('base64') }, 'one'));
  assert.equal(open(x, 'one'), 'Test');
});
test('Registration enforces server role, age and password policy', async () => {
  for (const change of [{ role: 'admin' }, { dob: '2099-01-01' }, { password: 'short' }])
    await api
      .post(users)
      .send({ ...alice, ...change })
      .expect(400);
  await api.post(users).send(alice).expect(201);
  await api.post(users).send(bob).expect(201);
});
test('Encrypted database fields and Argon2id verifier', async () => {
  const row = await collections.users.findOne({ emailIndex: emailIndex(alice.email) });
  assert.equal(row.role, 'user');
  assert.match(row.hashedPassword, /^\$argon2id\$/);
  for (const field of Object.values(alice)) assert.ok(!JSON.stringify(row).includes(field));
  assert.equal(open(row.email, row._id + ':email'), alice.email);
});
test('Login returns a minimal token and no password hash', async () => {
  a = (await login({ ...alice, email: alice.email.toUpperCase() }).expect(200)).body;
  b = (await login(bob).expect(200)).body;
  const payload = require('jsonwebtoken').decode(a.token);
  assert.ok([899, 900].includes(payload.exp - payload.iat));
  assert.equal(a.expiresAt, payload.exp * 1000);
  assert.ok(!payload.email && !payload.name && !a.user.hashedPassword);
});
test('User profiles and admin routes enforce permissions', async () => {
  await api.get(users).auth(a.token, { type: 'bearer' }).expect(403);
  await api
    .get(users + '/' + b.user._id)
    .auth(a.token, { type: 'bearer' })
    .expect(403);
  await api
    .get(users + '/' + a.user._id)
    .auth(a.token, { type: 'bearer' })
    .expect(200);
  await api
    .patch(users + '/' + b.user._id + '/role')
    .auth(a.token, { type: 'bearer' })
    .send({ role: 'admin' })
    .expect(403);
});
test('Authentication, validation and server-side owner assignment', async () => {
  await api.get(base).expect(401);
  await api
    .post(base)
    .auth(a.token, { type: 'bearer' })
    .send({ ...album, owner: 'Other' })
    .expect(400);
  const added = await api.post(base).auth(a.token, { type: 'bearer' }).send(album).expect(201);
  id = added.headers.location;
  assert.match(id, /^[0-9a-f]{24}$/);
  assert.match(added.body.message, /Created a new album/);
  const stored = await api.get(base + '/' + id).auth(a.token, { type: 'bearer' }).expect(200);
  assert.equal(stored.body.ownerId, a.user._id);
});
test('Second account cannot list, search, read, edit or remove first account album', async () => {
  for (const path of [base, base + '/search?query=Green'])
    await api.get(path).auth(b.token, { type: 'bearer' }).expect(200, []);
  for (const method of ['get', 'put', 'delete']) {
    const call = api[method](base + '/' + id).auth(b.token, { type: 'bearer' });
    if (method === 'put') call.send(album);
    await call.expect(404);
  }
  await api
    .put(base + '/' + id)
    .auth(a.token, { type: 'bearer' })
    .send({ ...album, rating: 5 })
    .expect(200);
});
test('Literal punctuation search and invalid ID handling', async () => {
  const r = await api
    .get(base + '/search')
    .query({ query: '.' })
    .auth(a.token, { type: 'bearer' })
    .expect(200);
  assert.equal(r.body.length, 1);
  await api
    .get(base + '/bad')
    .auth(a.token, { type: 'bearer' })
    .expect(400);
});
test('A missing rating keeps the existing value and edits cannot transfer ownership', async () => {
  const url = base + '/' + id;
  const owner = { type: 'bearer' };
  await api.put(url).auth(a.token, owner).send({ ...album, ownerId: b.user._id }).expect(400);
  await api.put(url).auth(a.token, owner).send(album).expect(200, { message: "Album updated successfully" });
  const updated = await api.get(url).auth(a.token, owner).expect(200);
  assert.equal(updated.body.rating, 5);
  assert.equal(updated.body.ownerId, a.user._id);
});

test('Search treats brackets and wildcards as ordinary text', async () => {
  for (const query of ['[', '.*', '(', '+']) {
    await api.get(base + '/search').query({ query }).auth(a.token, { type: 'bearer' }).expect(200, []);
  }
});

test('Administrator role changes invalidate prior sessions', async () => {
  await collections.users.updateOne(
    { emailIndex: emailIndex(bob.email) },
    { $set: { role: 'admin' }, $unset: { session: '' } },
  );
  b = (await login(bob)).body;
  await api.get(users).auth(b.token, { type: 'bearer' }).expect(200);
  await api
    .patch(users + '/' + a.user._id + '/role')
    .auth(b.token, { type: 'bearer' })
    .send({ role: 'admin' })
    .expect(204);
  await api.get(users).auth(a.token, { type: 'bearer' }).expect(401);
  await api
    .delete(base + '/' + id)
    .auth(b.token, { type: 'bearer' })
    .expect(200, { message: 'Album deleted successfully' });
});
test('Logout revokes the bearer token', async () => {
  await api.post('/api/v1/auth/logout').auth(b.token, { type: 'bearer' }).send({}).expect(204);
  await api.get(base).auth(b.token, { type: 'bearer' }).expect(401);
});
test('Login aliases share cooldown', async () => {
  for (let i = 0; i < 5; i++) await login({ ...bob, email: 'ip'+i+'@example.test', password: 'incorrect' }).expect(401);
  await api.post('/api/v1/login').send({ email: bob.email, password: bob.password }).expect(429);
});

app.set('trust proxy', 1);
const from = (path, ip) => api.post(path).set('X-Forwarded-For', '192.0.2.' + ip);
const signIn = (u, ip) => from('/api/v1/auth', ip).send({ email: u.email, password: u.password });
test('Reject common long passwords and repeated characters', async () => {
  for (const password of ['PasswordPassword!', 'aaaaaaaaaaaaaaaa']) {
    await from(users, 11)
      .send({ ...alice, password })
      .expect(400);
  }
});
test('Duplicate registration preserves the original account', async () => {
  await from(users, 12)
    .send({ ...bob, email: bob.email.toUpperCase(), password: key() })
    .expect(409);
  await signIn(bob, 12).expect(200);
});
test('Unknown account and wrong password have the same login response', async () => {
  const one = await signIn({ ...bob, email: 'missing@example.test' }, 13).expect(401);
  const two = await signIn({ ...bob, password: key() }, 13).expect(401);
  assert.deepEqual(one.body, two.body);
});
test('A later login invalidates a previous session', async () => {
  const old = await signIn(bob, 14).expect(200);
  const current = await signIn(bob, 14).expect(200);
  await api.get(base).auth(old.body.token, { type: 'bearer' }).expect(401);
  await api.get(base).auth(current.body.token, { type: 'bearer' }).expect(200);
});
test('Expired and incorrectly signed sessions are both rejected', async () => {
  const jwt = require('jsonwebtoken');
  const { signingKey } = require('../build/security');
  const { body } = await signIn(bob, 15).expect(200);
  const claims = jwt.decode(body.token);
  const expired = jwt.sign({ ...claims, exp: Math.floor(Date.now() / 1000) - 60 }, signingKey);
  const differentKey = jwt.sign(claims, randomBytes(32));
  for (const token of [expired, differentKey])
    await api.get(base).auth(token, { type: 'bearer' }).expect(401);
});
test('Account cooldown follows normalised email across addresses and endpoints', async () => {
  const person = { ...alice, email: 'cooldown@example.test' };
  await from(users, 20).send(person).expect(201);
  for (let i = 0; i < 5; i++) {
    await signIn(
      { ...person, email: i % 2 ? person.email.toUpperCase() : person.email, password: key() },
      21 + i,
    ).expect(401);
  }
  await from('/api/v1/login/login', 26)
    .send({ email: person.email, password: person.password })
    .expect(429);
  await signIn(bob, 26).expect(200);
});
test('Audit output records login decisions without contact details or credentials', async () => {
  const events = [];
  const old = console.info;
  console.info = (line) => events.push(line);
  try {
    await signIn({ ...bob, password: key() }, 31).expect(401);
    const ok = await signIn(bob, 31).expect(200);
    const lines = events.join('\n');
    assert.match(lines, /login_denied/);
    assert.match(lines, /login_success/);
    assert.match(lines, /"area":"auth"/);
    for (const secret of [
      bob.name,
      bob.email,
      bob.phonenumber,
      bob.password,
      ok.body.token,
      process.env.PII_KEY,
      process.env.JWT_SECRET,
    ])
      assert.ok(!lines.includes(secret));
  } finally {
    console.info = old;
  }
});
