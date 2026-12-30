// Local operator command. Only the first administrator can be bootstrapped here.
const { initDb, closeDb, collections } = require('../build/database');
const { emailIndex, open } = require('../build/security');
const readline = require('node:readline/promises').createInterface({
  input: process.stdin,
  output: process.stdout,
});
async function run() {
  const address = (await readline.question('Email of your verified demonstration account: '))
    .trim()
    .toLowerCase();
  await initDb();

  if (await collections.users.findOne({ role: 'admin' })) throw Error();
  const row = await collections.users.findOne({ emailIndex: emailIndex(address) });
  
  if (!row || open(row.email, row._id + ':email') !== address) throw Error();
  await collections.users.updateOne(
    { _id: row._id },
    { $set: { role: 'admin' }, $unset: { session: '' } },
  );
  console.log('First administrator assigned. Sign in again.');
}
run()
  .catch(() => {
    console.error('Check account, keys, connection and whether an admin exists.');
    process.exitCode = 1;
  })
  .finally(() => {
    readline.close();
    return closeDb();
  });
