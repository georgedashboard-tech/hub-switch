/* George Hub - device identity for the PWA / Android WebView (any modern browser).
 * Each install makes its own key pair. The private half is created "non-extractable", so the browser
 * never lets code read it out; copying the app's localStorage to another device does not copy the identity.
 * The device ID is a short hash of the public half, so it holds nothing personal.
 *
 *   const id   = await GeorgeHubDevice.deviceId();                       // e.g. D-3f9a-0c41-77be-12d0
 *   const code = await GeorgeHubDevice.activationCode({ licenseId: 'L-0001', clientId: 'C-001', platform: 'ios', build: 216 });
 *   // The client sends you `code`. Open tools/read-activation.html on your Mac, paste it, and it gives you the
 *   // licence line to add to switch-source.json (it also checks the code was made by that device).
 *   await GeorgeHubDevice.forget();                                      // part of a permanent-stop wipe: the next install is a new device
 *
 * Limits: a browser can still be backed up whole (for example a full phone backup restored onto a new phone).
 * Then the old device ID moves too. If you see the same device ID come back from a new phone, stop it and approve the new one.
 */
(function (root) {
  'use strict';
  var DB = 'george-hub-device', STORE = 'kv', KEY = 'device-key';

  function idbKv() {
    function open() {
      return new Promise(function (ok, bad) {
        var r = indexedDB.open(DB, 1);
        r.onupgradeneeded = function () { r.result.createObjectStore(STORE); };
        r.onsuccess = function () { ok(r.result); }; r.onerror = function () { bad(r.error); };
      });
    }
    function tx(mode, fn) {
      return open().then(function (db) {
        return new Promise(function (ok, bad) {
          var t = db.transaction(STORE, mode), req = fn(t.objectStore(STORE));
          t.oncomplete = function () { db.close(); ok(req && req.result); }; t.onerror = function () { db.close(); bad(t.error); };
        });
      });
    }
    return {
      get: function (k) { return tx('readonly', function (s) { return s.get(k); }); },
      put: function (k, v) { return tx('readwrite', function (s) { return s.put(v, k); }); },
      del: function (k) { return tx('readwrite', function (s) { return s.delete(k); }); }
    };
  }

  function b64url(bytes) {
    var s = ''; bytes = new Uint8Array(bytes);
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function hex(buf) { return Array.prototype.map.call(new Uint8Array(buf), function (b) { return ('0' + b.toString(16)).slice(-2); }).join(''); }

  function create(kv) {
    kv = kv || idbKv();
    async function keyPair() {
      var kp = await kv.get(KEY);
      if (kp && kp.privateKey && kp.publicKey) return kp;
      kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);   // false = private key can't be read out
      await kv.put(KEY, kp);
      return kp;
    }
    async function publicSpki() { return new Uint8Array(await crypto.subtle.exportKey('spki', (await keyPair()).publicKey)); }
    async function deviceId() {
      var h = hex(await crypto.subtle.digest('SHA-256', await publicSpki()));
      return 'D-' + h.slice(0, 4) + '-' + h.slice(4, 8) + '-' + h.slice(8, 12) + '-' + h.slice(12, 16);
    }
    // A code the client sends you. It is signed by the device key, so it can't be edited on the way.
    async function activationCode(o) {
      var body = { v: 1, lic: o.licenseId, client: o.clientId, device: await deviceId(), platform: o.platform, build: o.build || null,
                   pub: b64url(await publicSpki()), at: new Date().toISOString() };
      var bytes = new TextEncoder().encode(JSON.stringify(body));
      var sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, (await keyPair()).privateKey, bytes);
      return 'GHA1.' + b64url(bytes) + '.' + b64url(sig);
    }
    async function forget() { await kv.del(KEY); }
    return { deviceId: deviceId, activationCode: activationCode, forget: forget, create: create };
  }

  var api = create(typeof indexedDB !== 'undefined' ? undefined : { get: async function () {}, put: async function () {}, del: async function () {} });
  if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.GeorgeHubDevice = api;
})(typeof self !== 'undefined' ? self : this);
