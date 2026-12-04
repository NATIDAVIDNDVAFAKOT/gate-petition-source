// Who may sign in to the management page.
//
// Only a salted hash of each password is kept here, never the password itself. The passwords are
// 24 random characters (about 139 bits), so the hash cannot be turned back into the password and
// it is safe for this file to be public. The second factor (the authenticator-app secret) is not
// here at all: it is created at the admin's first sign-in and stored encrypted in the database.
//
// To replace a password, generate a new hash with: node scripts/new-admin-password.mjs

export const ADMINS = [
  { u: 'admin', pw: 'pbkdf2-sha256:5000:RTWuu0CiCB1DmjC3F12cjQ==:DfKg0Llf8IW5R9goMl9Yw8t0zo9kZ2ylnEkLarIoQh0=' },
  // mustChange: the password here is only a starting one. At the first sign-in the user has to
  // choose their own, which is then kept (encrypted) in the database and replaces this entry.
  { u: 'netanel.liroy', pw: 'pbkdf2-sha256:5000:4Eb/RuEtEl4ouAawfsD4Uw==:tEkfIBnhVWYUlBc2NQu5iWflxtYO4NVlhfX/+zsNkks=', mustChange: true },
];
