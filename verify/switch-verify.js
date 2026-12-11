/* George Hub - switch file check (PWA, Android WebView, any modern browser).
 * Holds NO secret: only PUBLIC keys go in the app.
 * Usage:
 *   const r = await GeorgeHubSwitch.check({
 *     urls: [                                   // first = GitHub, second = a mirror you control (any host works: the file is signed)
 *       'https://raw.githubusercontent.com/georgedashboard-tech/hub-switch/main/hub-switch.json',
 *       'https://<mirror>/hub-switch.json'
 *     ],
 *     publicKeys: { 'hub-1': MAIN_PUBLIC_PEM, 'hub-r': RECOVERY_PUBLIC_PEM },
 *     recoveryKeyIds: ['hub-r'],                // only these keys may revoke a key
 *     licenseId: 'L-0001', clientId: 'C-001',
 *     deviceId: await GeorgeHubDevice.deviceId(),   // from device-key.js
 *     platform: 'android',                      // android | windows | mac | ios
 *     build: 216, graceHours: 72
 *   });
 *   if (r.action === 'wipe') await GeorgeHubVault.wipe();   // permanent stop: delete local data + Google sign-in
 *   if (!r.allowed) lockApp(r.reason, r.message);            // pause, forced update, expiry...
 *   if (r.notice) showNotice(r.notice);                      // licence ends soon / in grace days
 *   if (r.update && r.update.available) showUpdate(r.update); // check the download with verifyDownload() before installing
 */
(function (root) {
  'use strict';
  var FORMAT = 'george-hub-switch', SIGNED = 'george-hub-switch-signed', APP = 'george-hub';
  var STATE_KEY = 'ghub.switch.state';
  var DAY = 864e5;

  function b64ToBytes(b64) {
    var bin = atob(b64.replace(/\s+/g, '')), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function pemToSpki(pem) {
    return b64ToBytes(pem.replace(/-----BEGIN PUBLIC KEY-----|-----END PUBLIC KEY-----/g, ''));
  }
  function hex(buf) { return Array.prototype.map.call(new Uint8Array(buf), function (b) { return ('0' + b.toString(16)).slice(-2); }).join(''); }
  // openssl writes ECDSA signatures as DER; WebCrypto wants raw r||s (64 bytes for P-256).
  function derToRaw(der) {
    var p = 0;
    function len() { var l = der[p++]; if (l & 0x80) { var n = l & 0x7f; l = 0; while (n--) l = (l << 8) | der[p++]; } return l; }
    function int32() {
      if (der[p++] !== 0x02) throw new Error('bad signature');
      var l = len(), v = der.slice(p, p + l); p += l;
      while (v.length > 32 && v[0] === 0) v = v.slice(1);
      if (v.length > 32) throw new Error('bad signature');
      var o = new Uint8Array(32); o.set(v, 32 - v.length); return o;
    }
    if (der[p++] !== 0x30) throw new Error('bad signature');
    len();
    var raw = new Uint8Array(64); raw.set(int32(), 0); raw.set(int32(), 32); return raw;
  }
  function keyMap(o) {
    if (o.publicKeys) return o.publicKeys;
    if (o.publicKeyPem) return { 'hub-1': o.publicKeyPem };
    throw new Error('no public key in the app');
  }

  // Returns { payload, keyId } only if the file is signed by a known, not-revoked key; throws otherwise.
  async function verifySigned(text, publicKeys, revokedKeys) {
    var outer = JSON.parse(text);
    if (outer.format !== SIGNED || outer.alg !== 'ES256') throw new Error('unknown switch format');
    var keyId = outer.key_id || 'hub-1';
    if (typeof publicKeys === 'string') publicKeys = { 'hub-1': publicKeys };
    if (!publicKeys[keyId]) throw new Error('unknown key ' + keyId);
    if ((revokedKeys || []).indexOf(keyId) >= 0) throw new Error('key ' + keyId + ' was revoked');
    var payloadBytes = b64ToBytes(outer.payload), sig = derToRaw(b64ToBytes(outer.sig));
    var key = await crypto.subtle.importKey('spki', pemToSpki(publicKeys[keyId]), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    var ok = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sig, payloadBytes);
    if (!ok) throw new Error('signature is not valid');
    var payload = JSON.parse(new TextDecoder('utf-8').decode(payloadBytes));
    if (payload.format !== FORMAT || payload.app !== APP || typeof payload.seq !== 'number') throw new Error('not a George Hub switch file');
    return { payload: payload, keyId: keyId };
  }

  // Status at any level: active | paused (temporary, keeps data) | stopped (permanent, wipe + new activation).
  // Old words still accepted: suspended = paused, revoked = stopped. A pause with "until" ends by itself on that date/time.
  function levelStatus(x, nowIso) {
    if (!x) return 'missing';
    var s = x.status || 'active';
    if (s === 'suspended') s = 'paused';
    if (s === 'revoked') s = 'stopped';
    if (s === 'paused' && x.until && nowIso >= x.until) s = 'active';
    return (s === 'active' || s === 'paused' || s === 'stopped') ? s : 'paused';
  }
  function daysBetween(fromDay, toDay) { return Math.round((Date.parse(toDay + 'T00:00:00Z') - Date.parse(fromDay + 'T00:00:00Z')) / DAY); }

  // Pure decision from a verified payload.
  // Order: global -> forced update -> client -> licence/device -> expiry (with grace days).
  // action: 'run' (open), 'lock' (closed, keep data), 'wipe' (closed, delete local data and Google sign-in, needs new activation).
  function evaluate(payload, o) {
    var now = o.now || new Date(), nowIso = now.toISOString(), today = nowIso.slice(0, 10);
    var g = payload.global || {};
    var c = (payload.clients || {})[o.clientId];
    var row = (payload.licenses || []).filter(function (l) { return l.lic === o.licenseId && l.client === o.clientId && l.device === o.deviceId; })[0];
    var msg = (row && row.message) || (c && c.message) || g.message || '';
    var u = (payload.updates || {})[o.platform] || {};
    var update = {
      available: o.build != null && typeof u.latest === 'number' && o.build < u.latest,
      required: o.build != null && typeof u.min === 'number' && o.build < u.min,
      latest: typeof u.latest === 'number' ? u.latest : null, url: u.url || '', notes: u.notes || '', sha256: (u.sha256 || '').toLowerCase()
    };
    function features() {
      if (!row) return [];
      var f = [].concat(((payload.plans || {})[row.plan]) || [], row.features || []);
      return f.filter(function (x, i) { return f.indexOf(x) === i; });
    }
    function out(allowed, action, reason, notice) {
      return { allowed: allowed, action: action, reason: reason, message: msg, update: update, notice: notice || null,
               plan: row && row.plan || null, features: allowed ? features() : [], expires: row && row.expires || null };
    }

    var gs = levelStatus(g.status ? g : { status: g.enabled === false ? 'paused' : 'active' }, nowIso);
    if (gs === 'stopped') return o.allowGlobalWipe ? out(false, 'wipe', 'global_stopped') : out(false, 'lock', 'global_stopped');
    if (gs === 'paused') return out(false, 'lock', 'global_paused');
    if (update.required) return out(false, 'lock', 'update_required');
    var cs = levelStatus(c, nowIso);
    if (cs === 'missing') return out(false, 'lock', 'client_unknown');
    if (cs === 'stopped') return out(false, 'wipe', 'client_stopped');
    if (cs === 'paused') return out(false, 'lock', 'client_paused');
    if (!row) return out(false, 'lock', 'device_not_approved');
    var rs = levelStatus(row, nowIso);
    if (rs === 'stopped') return out(false, 'wipe', 'device_stopped');
    if (rs === 'paused') return out(false, 'lock', 'device_paused');
    if (row.expires) {
      var left = daysBetween(today, row.expires);                       // 0 = last day
      var grace = typeof row.grace_days === 'number' ? row.grace_days : (typeof g.grace_days === 'number' ? g.grace_days : 0);
      var warn = typeof g.warn_days === 'number' ? g.warn_days : 7;
      if (left < 0 && -left <= grace) return out(true, 'run', 'expired_grace', { kind: 'expired_grace', days_left: grace + left });
      if (left < 0) return out(false, 'lock', 'expired');
      if (left <= warn) return out(true, 'run', 'ok', { kind: 'expires_soon', days_left: left });
    }
    return out(true, 'run', 'ok');
  }

  function defaultStore() {
    return {
      get: function () { try { return JSON.parse(localStorage.getItem(STATE_KEY)) || {}; } catch (e) { return {}; } },
      set: function (s) { localStorage.setItem(STATE_KEY, JSON.stringify(s)); }
    };
  }

  // Fetch every URL, keep the files that verify, apply key revocations from recovery-signed files, pick the newest.
  async function fetchBest(o, st, nowMs) {
    var keys = keyMap(o), recovery = o.recoveryKeyIds || ['hub-r'];
    var urls = o.urls || [o.url], found = [], errors = [];
    for (var i = 0; i < urls.length; i++) {
      try {
        var res = await (o.fetch || fetch)(urls[i] + (urls[i].indexOf('?') < 0 ? '?' : '&') + 't=' + nowMs, { cache: 'no-store' });
        if (!res.ok) throw new Error('http ' + res.status);
        var v = await verifySigned(await res.text(), keys, st.revokedKeys);
        var d = res.headers && res.headers.get && res.headers.get('date');
        v.serverMs = d ? Date.parse(d) : NaN;
        found.push(v);
      } catch (e) { errors.push(urls[i] + ': ' + (e.message || e)); }
    }
    // Only a recovery key may revoke, and a recovery key can never be revoked by a file.
    found.forEach(function (v) {
      if (recovery.indexOf(v.keyId) < 0) return;
      (v.payload.revoke_keys || []).forEach(function (k) {
        if (recovery.indexOf(k) < 0 && (st.revokedKeys || []).indexOf(k) < 0) { st.revokedKeys = (st.revokedKeys || []).concat([k]); v.revokedNow = (v.revokedNow || []).concat([k]); }
      });
    });
    found = found.filter(function (v) { return (st.revokedKeys || []).indexOf(v.keyId) < 0; });
    if (!found.length) throw new Error(errors.join(' | ') || 'no valid switch file');
    found.sort(function (a, b) { return b.payload.seq - a.payload.seq; });
    var best = found[0];
    var lastKeyRevoked = st.lastKeyId && (st.revokedKeys || []).indexOf(st.lastKeyId) >= 0;
    if (st.lastSeq != null && best.payload.seq < st.lastSeq && !lastKeyRevoked) throw new Error('older switch file than the last one seen');
    return best;
  }

  // Online check with offline grace, clock guards and key revocation.
  async function check(o) {
    var store = o.store || defaultStore();
    var st = store.get();
    var nowMs = (o.now || new Date()).getTime();
    var graceMs = (o.graceHours == null ? 72 : o.graceHours) * 3600e3;
    var finish = function (r) {
      st.lastSeenAt = Math.max(st.lastSeenAt || 0, nowMs);
      store.set(st); return r;
    };
    if (st.stopped) return finish({ allowed: false, action: 'wipe', reason: 'stopped_on_device' });   // stays stopped until the app wipes its data (and this state)
    if (st.lastSeenAt && nowMs < st.lastSeenAt - 5 * 60e3) return finish({ allowed: false, action: 'lock', reason: 'clock_moved_back' });
    try {
      var best = await fetchBest(o, st, nowMs), payload = best.payload;
      // Decide by the server's clock when the device clock is off by more than a day.
      var evalMs = nowMs, clockOff = false;
      if (!isNaN(best.serverMs) && Math.abs(best.serverMs - nowMs) > DAY) { evalMs = best.serverMs; clockOff = true; }
      if (payload.issued_at && evalMs < Date.parse(payload.issued_at) - DAY) return finish({ allowed: false, action: 'lock', reason: 'clock_moved_back', source: 'online' });
      var r = evaluate(payload, { licenseId: o.licenseId, clientId: o.clientId, deviceId: o.deviceId, platform: o.platform, build: o.build,
                                  now: new Date(evalMs), allowGlobalWipe: !!o.allowGlobalWipe });
      if (r.action === 'wipe') st.stopped = true;
      st.lastSeq = payload.seq;
      st.lastKeyId = best.keyId;
      st.lastAllowed = r.allowed;
      st.lastOkAt = r.allowed ? nowMs : 0;   // a 'no' wipes the grace, so a stopped device stays locked offline
      st.lastFeatures = r.features || [];
      st.lastExpires = r.expires;
      r.source = 'online'; r.keyId = best.keyId; r.clockOff = clockOff;
      if (best.revokedNow) r.revokedKeys = best.revokedNow;
      return finish(r);
    } catch (e) {
      var today = new Date(nowMs).toISOString().slice(0, 10);
      var expiredOffline = st.lastExpires && today > st.lastExpires;
      if (st.lastAllowed && st.lastOkAt && nowMs - st.lastOkAt <= graceMs && !expiredOffline) {
        return finish({ allowed: true, action: 'run', reason: 'offline_grace', features: st.lastFeatures || [], source: 'cache', error: String(e.message || e) });
      }
      return finish({ allowed: false, action: 'lock', reason: expiredOffline ? 'expired' : 'cannot_verify', source: 'none', error: String(e.message || e) });
    }
  }

  // Check a downloaded update (APK / exe / jar) against the sha256 in the signed switch file before installing it.
  async function verifyDownload(bytes, sha256hex) {
    if (!sha256hex) throw new Error('no sha256 in the switch file for this update');
    var h = hex(await crypto.subtle.digest('SHA-256', bytes));
    return h === sha256hex.toLowerCase();
  }

  var api = { check: check, verifySigned: verifySigned, evaluate: evaluate, verifyDownload: verifyDownload, derToRaw: derToRaw };
  if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.GeorgeHubSwitch = api;
})(typeof self !== 'undefined' ? self : this);
