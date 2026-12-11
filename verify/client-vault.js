/* George Hub - encrypted storage on the client's device (PWA / Android WebView).
 * Everything the hub keeps on the device (Google sign-in, cached mail/Drive data, settings) goes through here.
 * Data is sealed with AES-256-GCM. The key is created "non-extractable" in IndexedDB, so the browser never
 * lets code read it out, and a copy of the stored data is useless on any other device.
 *
 *   await GeorgeHubVault.put('google', { access_token, refresh_token, email });
 *   const g = await GeorgeHubVault.get('google');
 *   await GeorgeHubVault.wipe({ googleTokens: [g && g.access_token, g && g.refresh_token] });   // permanent stop
 *
 * wipe() deletes the key first (after that nothing stored can be opened again, even if a copy survives),
 * then the data, localStorage, sessionStorage, the page caches and the device identity, and asks Google
 * to cancel the tokens so the hub's access to that Google account ends too.
 */
(function (root) {
  'use strict';
  var DB = 'george-hub-vault', STORE = 'kv', KEY = 'vault-key';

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
      del: function (k) { return tx('readwrite', function (s) { return s.delete(k); }); },
      keys: function () { return tx('readonly', function (s) { return s.getAllKeys(); }); },
      dropAll: function () { return new Promise(function (ok) { var r = indexedDB.deleteDatabase(DB); r.onsuccess = r.onerror = r.onblocked = function () { ok(); }; }); }
    };
  }

  function create(kv, hooks) {
    kv = kv || idbKv(); hooks = hooks || {};
    async function key(make) {
      var k = await kv.get(KEY);
      if (k || !make) return k || null;
      k = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      await kv.put(KEY, k);
      return k;
    }
    async function put(name, value) {
      var iv = crypto.getRandomValues(new Uint8Array(12));
      var data = new TextEncoder().encode(JSON.stringify(value));
      var ad = new TextEncoder().encode('ghub:' + name);   // a sealed item can't be moved under another name
      var ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv, additionalData: ad }, await key(true), data);
      await kv.put('v:' + name, { iv: iv, ct: new Uint8Array(ct) });
    }
    async function get(name) {
      var rec = await kv.get('v:' + name), k = await key(false);
      if (!rec || !k) return null;
      var ad = new TextEncoder().encode('ghub:' + name);
      var pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: rec.iv, additionalData: ad }, k, rec.ct);
      return JSON.parse(new TextDecoder().decode(pt));
    }
    async function remove(name) { await kv.del('v:' + name); }

    // Ask Google to cancel a token. Works for access and refresh tokens; failures are ignored (the token is deleted locally anyway).
    async function revokeGoogleToken(token) {
      if (!token) return;
      try {
        await (hooks.fetch || fetch)('https://oauth2.googleapis.com/revoke', {
          method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'token=' + encodeURIComponent(token)
        });
      } catch (e) { /* offline: the local copy is gone; the token also dies on its own */ }
    }

    async function wipe(o) {
      o = o || {};
      await kv.del(KEY);                                           // 1) key first: from here on, nothing sealed can be opened
      for (var t of (o.googleTokens || [])) await revokeGoogleToken(t);   // 2) end the hub's access to the Google account
      if (kv.keys) { for (var k of (await kv.keys())) await kv.del(k); }
      if (kv.dropAll) await kv.dropAll();
      try { localStorage.clear(); sessionStorage.clear(); } catch (e) {}
      try { if (typeof caches !== 'undefined') for (var c of await caches.keys()) await caches.delete(c); } catch (e) {}
      try { if (root.GeorgeHubDevice) await root.GeorgeHubDevice.forget(); } catch (e) {}
      if (hooks.afterWipe) await hooks.afterWipe();
    }
    return { put: put, get: get, remove: remove, wipe: wipe, revokeGoogleToken: revokeGoogleToken, create: create };
  }

  var api = typeof indexedDB !== 'undefined' ? create() : { create: create };
  if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.GeorgeHubVault = api;
})(typeof self !== 'undefined' ? self : this);
