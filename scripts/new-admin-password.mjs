#!/usr/bin/env node
// Prints a new random admin password and the line to put in src/admins.js.
//   node scripts/new-admin-password.mjs [username]
// The password is shown once, here. Only its hash goes into the source code.
import { hashPassword, randomBytes } from '../src/crypto.js';

const user = (process.argv[2] || 'admin').toLowerCase();
if (!/^[a-z0-9._-]{3,40}$/.test(user)) { console.error('Username: 3-40 characters from a-z, 0-9, dot, dash, underscore.'); process.exit(1); }

// 24 characters from 55 unambiguous symbols: about 139 bits of entropy.
const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';
let password = '';
while (password.length < 24) {
  for (const b of randomBytes(48)) {
    if (b < 256 - (256 % alphabet.length) && password.length < 24) password += alphabet[b % alphabet.length];
  }
}
console.log('Password (keep it in a password manager):', password);
console.log('Line for src/admins.js:');
console.log(`  { u: '${user}', pw: '${await hashPassword(password)}' },`);
