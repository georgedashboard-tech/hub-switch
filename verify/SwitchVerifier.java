/*
 * George Hub - switch file check for the desktop app (Java 11+) and Android (API 26+).
 * Holds NO secret: only PUBLIC keys go in the app.
 *
 *   Map<String,String> keys = Map.of("hub-1", MAIN_PUBLIC_PEM, "hub-r", RECOVERY_PUBLIC_PEM);
 *   SwitchVerifier v = new SwitchVerifier(keys, Set.of("hub-r"), store);   // store keeps lastSeq / lastOkAt / revoked keys
 *   SwitchVerifier.Result r = v.check(List.of(GITHUB_URL, MIRROR_URL), "L-0001", "C-001", deviceId, "windows", 216, 72);
 *   if (r.action.equals("wipe")) vault.wipe();                 // permanent stop: delete local data + Google sign-in
 *   if (!r.allowed) lockApp(r.reason, r.message);              // pause, forced update, expiry...
 *   if (r.notice != null) showNotice(r.notice, r.noticeDays);  // licence ends soon / in grace days
 *   if (r.updateAvailable) showUpdate(r.latestBuild, r.updateUrl);   // then SwitchVerifier.verifyDownload(file, r.updateSha256)
 *
 * Android: run check() off the main thread, and back the Store with encrypted storage (see LocalVault / AndroidKeystoreKeys).
 */
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.*;

public final class SwitchVerifier {

    public interface Store { String get(String k); void put(String k, String v); }

    /** action: "run" (open), "lock" (closed, keep data), "wipe" (closed, delete local data and Google sign-in, needs new activation). */
    public static final class Result {
        public final boolean allowed; public final String action, reason, message, source;
        public final List<String> features; public final String plan, expires;
        public final String notice; public final Integer noticeDays;            // "expires_soon" or "expired_grace"
        public final boolean updateAvailable, updateRequired; public final Long latestBuild; public final String updateUrl, updateNotes, updateSha256;
        public String keyId; public boolean clockOff; public List<String> revokedNow = Collections.emptyList();
        Result(boolean a, String act, String r, String m, List<String> f, String s, String plan, String expires, String notice, Integer nd,
               boolean ua, boolean ur, Long lb, String url, String notes, String sha) {
            allowed = a; action = act; reason = r; message = m == null ? "" : m; features = f == null ? Collections.emptyList() : f; source = s;
            this.plan = plan; this.expires = expires; this.notice = notice; this.noticeDays = nd;
            updateAvailable = ua; updateRequired = ur; latestBuild = lb; updateUrl = url == null ? "" : url; updateNotes = notes == null ? "" : notes;
            updateSha256 = sha == null ? "" : sha.toLowerCase(Locale.ROOT);
        }
        static Result simple(boolean a, String act, String r, List<String> f, String s) {
            return new Result(a, act, r, "", f, s, null, null, null, null, false, false, null, "", "", "");
        }
        @Override public String toString() {
            return action.toUpperCase(Locale.ROOT) + " " + reason + " (" + source + ") " + features + (notice != null ? " " + notice + ":" + noticeDays : "")
                + (updateAvailable ? " update->" + latestBuild : "");
        }
    }

    private static final class Verified { Map<String, Object> payload; String keyId; long serverMs = -1; List<String> revokedNow = new ArrayList<>(); }

    private final Map<String, PublicKey> keys = new HashMap<>();
    private final Set<String> recoveryKeyIds;
    private final Store store;
    /** Off by default: a "stopped" for everyone locks every copy but keeps their data, so one bad file can't erase all clients. */
    public boolean allowGlobalWipe = false;

    public SwitchVerifier(Map<String, String> publicKeyPems, Set<String> recoveryKeyIds, Store store) throws Exception {
        for (Map.Entry<String, String> e : publicKeyPems.entrySet()) keys.put(e.getKey(), pem(e.getValue()));
        this.recoveryKeyIds = recoveryKeyIds == null ? Collections.singleton("hub-r") : recoveryKeyIds;
        this.store = store;
    }
    public SwitchVerifier(String publicKeyPem, Store store) throws Exception { this(Collections.singletonMap("hub-1", publicKeyPem), null, store); }

    private static PublicKey pem(String p) throws Exception {
        String b64 = p.replace("-----BEGIN PUBLIC KEY-----", "").replace("-----END PUBLIC KEY-----", "").replaceAll("\\s", "");
        return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(b64)));
    }

    /** Returns the payload only if signed by a known, not-revoked key; throws otherwise. */
    @SuppressWarnings("unchecked")
    Verified verifySigned(String text, Set<String> revoked) throws Exception {
        Map<String, Object> outer = (Map<String, Object>) Json.parse(text);
        if (!"george-hub-switch-signed".equals(outer.get("format")) || !"ES256".equals(outer.get("alg"))) throw new Exception("unknown switch format");
        String keyId = outer.get("key_id") instanceof String ? (String) outer.get("key_id") : "hub-1";
        PublicKey k = keys.get(keyId);
        if (k == null) throw new Exception("unknown key " + keyId);
        if (revoked.contains(keyId)) throw new Exception("key " + keyId + " was revoked");
        byte[] payload = Base64.getDecoder().decode(((String) outer.get("payload")).replaceAll("\\s", ""));
        byte[] sig = Base64.getDecoder().decode(((String) outer.get("sig")).replaceAll("\\s", ""));
        Signature s = Signature.getInstance("SHA256withECDSA");   // openssl's DER signature works as-is here
        s.initVerify(k); s.update(payload);
        if (!s.verify(sig)) throw new Exception("signature is not valid");
        Map<String, Object> p = (Map<String, Object>) Json.parse(new String(payload, StandardCharsets.UTF_8));
        if (!"george-hub-switch".equals(p.get("format")) || !"george-hub".equals(p.get("app")) || !(p.get("seq") instanceof Number)) throw new Exception("not a George Hub switch file");
        Verified v = new Verified(); v.payload = p; v.keyId = keyId; return v;
    }

    /** Status at any level: active | paused (temporary) | stopped (permanent). suspended = paused, revoked = stopped. A pause with "until" ends by itself. */
    @SuppressWarnings("unchecked")
    static String levelStatus(Object o, String nowIso) {
        if (!(o instanceof Map)) return "missing";
        Map<String, Object> x = (Map<String, Object>) o;
        String s = x.get("status") instanceof String ? (String) x.get("status") : "active";
        if (s.equals("suspended")) s = "paused";
        if (s.equals("revoked")) s = "stopped";
        if (s.equals("paused") && x.get("until") instanceof String && !((String) x.get("until")).isEmpty() && nowIso.compareTo((String) x.get("until")) >= 0) s = "active";
        return (s.equals("active") || s.equals("paused") || s.equals("stopped")) ? s : "paused";
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object o) { return o instanceof Map ? (Map<String, Object>) o : Collections.emptyMap(); }
    private static String str(Map<String, Object> m, String k) { return m.get(k) instanceof String ? (String) m.get(k) : ""; }
    private static Integer intOrNull(Object o) { return o instanceof Number ? ((Number) o).intValue() : null; }
    @SuppressWarnings("unchecked")
    private static List<String> strings(Object o) {
        List<String> out = new ArrayList<>();
        if (o instanceof List) for (Object x : (List<Object>) o) out.add(String.valueOf(x));
        return out;
    }

    /** Pure decision from a verified payload. Order: global, forced update, client, licence/device, expiry (with grace days). */
    @SuppressWarnings("unchecked")
    public static Result evaluate(Map<String, Object> p, String lic, String client, String device, String platform, Integer build, Instant now, boolean allowGlobalWipe) {
        String nowIso = now.toString(); LocalDate today = now.atZone(ZoneOffset.UTC).toLocalDate();
        Map<String, Object> g = map(p.get("global"));
        Object c = map(p.get("clients")).get(client);
        Map<String, Object> row = null;
        if (p.get("licenses") instanceof List) for (Object o : (List<Object>) p.get("licenses")) {
            Map<String, Object> l = map(o);
            if (lic.equals(l.get("lic")) && client.equals(l.get("client")) && device.equals(l.get("device"))) { row = l; break; }
        }
        final Map<String, Object> r0 = row;
        String msg = row != null && !str(row, "message").isEmpty() ? str(row, "message") : !str(map(c), "message").isEmpty() ? str(map(c), "message") : str(g, "message");
        Map<String, Object> u = map(map(p.get("updates")).get(platform));
        Long latest = u.get("latest") instanceof Number ? ((Number) u.get("latest")).longValue() : null;
        Long min = u.get("min") instanceof Number ? ((Number) u.get("min")).longValue() : null;
        boolean ua = build != null && latest != null && build < latest, ur = build != null && min != null && build < min;
        String plan = r0 == null || str(r0, "plan").isEmpty() ? null : str(r0, "plan");
        String expires = r0 == null || str(r0, "expires").isEmpty() ? null : str(r0, "expires");
        class R { Result make(boolean ok, String act, String reason, String notice, Integer nd) {
            List<String> f = new ArrayList<>();
            if (ok && r0 != null) {
                if (plan != null) f.addAll(strings(map(p.get("plans")).get(plan)));
                for (String x : strings(r0.get("features"))) if (!f.contains(x)) f.add(x);
            }
            return new Result(ok, act, reason, msg, f, "online", plan, expires, notice, nd, ua, ur, latest, str(u, "url"), str(u, "notes"), str(u, "sha256"));
        } }
        R r = new R();

        String gs = g.containsKey("status") ? levelStatus(g, nowIso) : (Boolean.FALSE.equals(g.get("enabled")) ? "paused" : "active");
        if (gs.equals("stopped")) return r.make(false, allowGlobalWipe ? "wipe" : "lock", "global_stopped", null, null);
        if (gs.equals("paused")) return r.make(false, "lock", "global_paused", null, null);
        if (ur) return r.make(false, "lock", "update_required", null, null);
        String cs = levelStatus(c, nowIso);
        if (cs.equals("missing")) return r.make(false, "lock", "client_unknown", null, null);
        if (cs.equals("stopped")) return r.make(false, "wipe", "client_stopped", null, null);
        if (cs.equals("paused")) return r.make(false, "lock", "client_paused", null, null);
        if (r0 == null) return r.make(false, "lock", "device_not_approved", null, null);
        String rs = levelStatus(r0, nowIso);
        if (rs.equals("stopped")) return r.make(false, "wipe", "device_stopped", null, null);
        if (rs.equals("paused")) return r.make(false, "lock", "device_paused", null, null);
        if (expires != null) {
            long left = ChronoUnit.DAYS.between(today, LocalDate.parse(expires));   // 0 = last day
            Integer gd = intOrNull(r0.get("grace_days")); if (gd == null) gd = intOrNull(g.get("grace_days")); if (gd == null) gd = 0;
            Integer warn = intOrNull(g.get("warn_days")); if (warn == null) warn = 7;
            if (left < 0 && -left <= gd) return r.make(true, "run", "expired_grace", "expired_grace", (int) (gd + left));
            if (left < 0) return r.make(false, "lock", "expired", null, null);
            if (left <= warn) return r.make(true, "run", "ok", "expires_soon", (int) left);
        }
        return r.make(true, "run", "ok", null, null);
    }

    private Set<String> revoked() {
        String s = store.get("revokedKeys");
        return s == null || s.isEmpty() ? new LinkedHashSet<>() : new LinkedHashSet<>(Arrays.asList(s.split(",")));
    }

    /** Fetch every URL, keep the files that verify, apply key revocations from recovery-signed files, pick the newest. */
    @SuppressWarnings("unchecked")
    private Verified fetchBest(List<String> urls, long now) throws Exception {
        Set<String> revoked = revoked();
        List<Verified> found = new ArrayList<>(); StringBuilder errors = new StringBuilder();
        for (String url : urls) {
            try {
                long[] serverMs = { -1 };
                Verified v = verifySigned(fetch(url + (url.contains("?") ? "&" : "?") + "t=" + now, serverMs), revoked);
                v.serverMs = serverMs[0]; found.add(v);
            } catch (Exception e) { errors.append(url).append(": ").append(e.getMessage()).append(" | "); }
        }
        for (Verified v : found) {   // only a recovery key may revoke, and a recovery key can never be revoked by a file
            if (!recoveryKeyIds.contains(v.keyId)) continue;
            for (String k : strings(v.payload.get("revoke_keys"))) if (!recoveryKeyIds.contains(k) && revoked.add(k)) v.revokedNow.add(k);
        }
        store.put("revokedKeys", String.join(",", revoked));
        found.removeIf(v -> revoked.contains(v.keyId));
        if (found.isEmpty()) throw new Exception(errors.length() > 0 ? errors.toString() : "no valid switch file");
        found.sort((a, b) -> Long.compare(((Number) b.payload.get("seq")).longValue(), ((Number) a.payload.get("seq")).longValue()));
        Verified best = found.get(0);
        String last = store.get("lastSeq"), lastKey = store.get("lastKeyId");
        boolean lastKeyRevoked = lastKey != null && revoked.contains(lastKey);
        if (last != null && ((Number) best.payload.get("seq")).longValue() < Long.parseLong(last) && !lastKeyRevoked) throw new Exception("older switch file than the last one seen");
        return best;
    }

    /** Online check with offline grace, clock guards and key revocation. */
    public Result check(List<String> urls, String lic, String client, String device, String platform, Integer build, int graceHours) {
        return check(urls, lic, client, device, platform, build, graceHours, System.currentTimeMillis());
    }

    Result check(List<String> urls, String lic, String client, String device, String platform, Integer build, int graceHours, long now) {
        long lastSeen = num(store.get("lastSeenAt"));
        final long DAY = 86_400_000L;
        try {
            if ("true".equals(store.get("stopped"))) return Result.simple(false, "wipe", "stopped_on_device", null, "cache");   // until the app wipes its data
            if (lastSeen > 0 && now < lastSeen - 5 * 60_000L) return Result.simple(false, "lock", "clock_moved_back", null, "none");
            Verified best = fetchBest(urls, now);
            Map<String, Object> p = best.payload;
            long evalMs = now; boolean clockOff = false;
            if (best.serverMs > 0 && Math.abs(best.serverMs - now) > DAY) { evalMs = best.serverMs; clockOff = true; }   // decide by the server's clock
            String issued = str(p, "issued_at");
            if (!issued.isEmpty() && evalMs < Instant.parse(issued).toEpochMilli() - DAY) return Result.simple(false, "lock", "clock_moved_back", null, "online");
            Result r = evaluate(p, lic, client, device, platform, build, Instant.ofEpochMilli(evalMs), allowGlobalWipe);
            r.keyId = best.keyId; r.clockOff = clockOff; r.revokedNow = best.revokedNow;
            if (r.action.equals("wipe")) store.put("stopped", "true");
            store.put("lastSeq", Long.toString(((Number) p.get("seq")).longValue()));
            store.put("lastKeyId", best.keyId);
            store.put("lastAllowed", Boolean.toString(r.allowed));
            store.put("lastOkAt", Long.toString(r.allowed ? now : 0));   // a 'no' wipes the grace
            store.put("lastFeatures", String.join(",", r.features));
            store.put("lastExpires", r.expires == null ? "" : r.expires);
            return r;
        } catch (Exception e) {
            String today = Instant.ofEpochMilli(now).atZone(ZoneOffset.UTC).toLocalDate().toString();
            String le = store.get("lastExpires");
            boolean expiredOffline = le != null && !le.isEmpty() && today.compareTo(le) > 0;
            if (!expiredOffline && "true".equals(store.get("lastAllowed")) && num(store.get("lastOkAt")) > 0 && now - num(store.get("lastOkAt")) <= graceHours * 3_600_000L) {
                String lf = store.get("lastFeatures");
                return Result.simple(true, "run", "offline_grace", lf == null || lf.isEmpty() ? null : Arrays.asList(lf.split(",")), "cache");
            }
            return Result.simple(false, "lock", expiredOffline ? "expired" : "cannot_verify", null, "none");
        } finally {
            store.put("lastSeenAt", Long.toString(Math.max(lastSeen, now)));
        }
    }

    /** Check a downloaded update (APK / exe / jar) against the sha256 in the signed switch file before installing it. */
    public static boolean verifyDownload(Path file, String sha256hex) throws Exception {
        if (sha256hex == null || sha256hex.isEmpty()) throw new Exception("no sha256 in the switch file for this update");
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (InputStream in = Files.newInputStream(file)) { byte[] b = new byte[65536]; int n; while ((n = in.read(b)) > 0) md.update(b, 0, n); }
        StringBuilder h = new StringBuilder(); for (byte x : md.digest()) h.append(String.format("%02x", x));
        return h.toString().equals(sha256hex.toLowerCase(Locale.ROOT));
    }

    private static long num(String s) { try { return s == null ? 0 : Long.parseLong(s); } catch (NumberFormatException e) { return 0; } }

    /** Overridable for tests. serverMs[0] gets the server's Date header when there is one. */
    String fetch(String u, long[] serverMs) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(u).openConnection();
        c.setConnectTimeout(10_000); c.setReadTimeout(10_000); c.setUseCaches(false);
        if (c.getResponseCode() != 200) throw new Exception("http " + c.getResponseCode());
        long d = c.getHeaderFieldDate("Date", -1); if (d > 0) serverMs[0] = d;
        try (InputStream in = c.getInputStream(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] b = new byte[8192]; int n; while ((n = in.read(b)) > 0) out.write(b, 0, n);
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    /** Small JSON reader (objects, arrays, strings, numbers, true/false/null), so no library is needed. */
    static final class Json {
        private final String s; private int i;
        private Json(String s) { this.s = s; }
        static Object parse(String s) { Json j = new Json(s); Object v = j.val(); j.ws(); if (j.i != s.length()) throw new IllegalArgumentException("extra text"); return v; }
        private void ws() { while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++; }
        private Object val() {
            ws(); if (i >= s.length()) throw new IllegalArgumentException("end of text");
            char ch = s.charAt(i);
            if (ch == '{') { i++; Map<String, Object> m = new LinkedHashMap<>(); ws(); if (s.charAt(i) == '}') { i++; return m; }
                while (true) { ws(); String k = str(); ws(); expect(':'); m.put(k, val()); ws(); if (s.charAt(i) == ',') { i++; continue; } expect('}'); return m; } }
            if (ch == '[') { i++; List<Object> l = new ArrayList<>(); ws(); if (s.charAt(i) == ']') { i++; return l; }
                while (true) { l.add(val()); ws(); if (s.charAt(i) == ',') { i++; continue; } expect(']'); return l; } }
            if (ch == '"') return str();
            if (s.startsWith("true", i)) { i += 4; return Boolean.TRUE; }
            if (s.startsWith("false", i)) { i += 5; return Boolean.FALSE; }
            if (s.startsWith("null", i)) { i += 4; return null; }
            int st = i; while (i < s.length() && "+-0123456789.eE".indexOf(s.charAt(i)) >= 0) i++;
            if (st == i) throw new IllegalArgumentException("bad value at " + st);
            String n = s.substring(st, i);
            return (n.contains(".") || n.contains("e") || n.contains("E")) ? (Object) Double.parseDouble(n) : (Object) Long.parseLong(n);
        }
        private void expect(char c) { if (i >= s.length() || s.charAt(i) != c) throw new IllegalArgumentException("expected " + c + " at " + i); i++; }
        private String str() {
            expect('"'); StringBuilder b = new StringBuilder();
            while (true) {
                char c = s.charAt(i++);
                if (c == '"') return b.toString();
                if (c != '\\') { b.append(c); continue; }
                char e = s.charAt(i++);
                switch (e) {
                    case 'n': b.append('\n'); break; case 't': b.append('\t'); break; case 'r': b.append('\r'); break;
                    case 'b': b.append('\b'); break; case 'f': b.append('\f'); break;
                    case 'u': b.append((char) Integer.parseInt(s.substring(i, i + 4), 16)); i += 4; break;
                    default: b.append(e);
                }
            }
        }
    }
}
