/* George Hub - the two PUBLIC switch keys and the switch file links. Not secret: safe to ship inside the app.
 * Load this before switch-verify.js, then:
 *   const r = await GeorgeHubSwitch.check(Object.assign({}, GeorgeHubKeys, { licenseId, clientId, deviceId, platform, build, graceHours: 72 }));
 * Made on George's Mac on 2026-12-11 with make-keys.sh. If a key is ever replaced, change it here and ship an update.
 */
(function (root) {
  'use strict';
  var keys = {
    urls: [
      'https://raw.githubusercontent.com/georgedashboard-tech/hub-switch/main/hub-switch.json'
      // second link (mirror): add it here once decision 7 in the plan is made
    ],
    publicKeys: {
      'hub-1':   // main key: signs every switch file
        '-----BEGIN PUBLIC KEY-----\n' +
        'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7Yuk5hoxG/bHWs6AMBjlphLtim/H\n' +
        '/DGcFOclEfD/Bv6XQv3ExGxbpnrcFm5OER3Q5BEYkXhKhFeUHad4gyvwGA==\n' +
        '-----END PUBLIC KEY-----\n',
      'hub-r':   // recovery key: kept offline, only used to revoke a lost or stolen main key
        '-----BEGIN PUBLIC KEY-----\n' +
        'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIZx5ysKfaM2bnUnfkAPJ5/MDP7cf\n' +
        '4zE+TDXbF1xu+iaFA19ttMNo3IYf+v4ovkMwtAY7tderryxlaYY/LriPdA==\n' +
        '-----END PUBLIC KEY-----\n'
    },
    recoveryKeyIds: ['hub-r']
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = keys;
  else root.GeorgeHubKeys = keys;
})(typeof self !== 'undefined' ? self : this);
