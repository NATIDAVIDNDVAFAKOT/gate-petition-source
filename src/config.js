// Site settings. This is the one place to change building numbers, apartment counts and limits.
// The server validates against these values; the residents' page reads the public part from /api/config.

export const SITE = {
  // building number -> highest apartment number in that building (apartments are numbered 1..N)
  buildings: { 1: 36, 3: 36, 5: 36 },

  limits: {
    bodyBytes: 48 * 1024,        // largest request body the server will read
    signPerIpPerHour: 60,        // generous: filtered-internet providers can put many homes behind one address
    signPerDay: 500,             // whole-site ceiling on accepted submissions per day
    codeFailsPerIpPerHour: 15,   // wrong residents'-code attempts
    loginFailsPerIp: 20,         // per 15 minutes
    loginFailsPerUserIp: 8,      // per 15 minutes
    loginFailsPerUser: 60,       // per hour, across all addresses
    detailsPerRequest: 12,       // records per admin details request (keeps each request light)
    listPage: 60,                // records per page of the admin list (same reason)
    adminAccounts: 20,           // most accounts the management page can have
    passwordMin: 8,              // shortest password a user may choose
    startingPasswordSeconds: 7 * 86400, // a starting password nobody used stops working after this long
  },

  session: {
    absoluteSeconds: 8 * 60 * 60, // a session never lives longer than this
    idleSeconds: 30 * 60,         // and ends after this long without activity
  },
};

export function totalApartments() {
  return Object.values(SITE.buildings).reduce((a, b) => a + b, 0);
}

export function publicConfig(env) {
  return {
    buildings: SITE.buildings,
    codeRequired: Boolean(env && typeof env.RESIDENT_CODE === 'string' && env.RESIDENT_CODE.length > 0),
  };
}
