/*
 * George Hub - encrypted storage on the client's device, for the desktop app (Java 11+) and Android (API 26+).
 * Everything the hub keeps on the device (Google sign-in, cached data, the switch state) goes through here.
 * Data is sealed with AES-256-GCM; where the key lives depends on the system:
 *
 *   Mac      -> the login Keychain                (KeyProviders.macKeychain())
 *   Windows  -> a key file sealed by Windows DPAPI (KeyProviders.windowsDpapi(dir)), readable only by that Windows user
 *   Android  -> Android Keystore, key can't leave the phone (AndroidKeystoreKeys.vaultKey())
 *   other    -> a key file only the user can read  (KeyProviders.plainFile(dir)), the weakest option
 *
 *   LocalVault v = new LocalVault(dataDir, KeyProviders.forThisSystem(dataDir));
 *   v.put("google", tokenJsonBytes);  byte[] t = v.get("google");
 *   v.wipe(List.of(accessToken, refreshToken));   // permanent stop: key first, then data, then ask Google to cancel the tokens
 *
 * After wipe() deletes the key, nothing stored can be opened again, even if a copy of the files survives.
 */
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.*;

public final class LocalVault {

    /** Where the vault key lives. get(true) makes one if there is none; destroy() deletes it for good. */
    public interface KeyProvider { SecretKey get(boolean create) throws Exception; void destroy() throws Exception; }

    private final Path dir;
    private final KeyProvider keys;

    public LocalVault(Path dir, KeyProvider keys) throws Exception {
        this.dir = dir; this.keys = keys;
        Files.createDirectories(dir);
        KeyProviders.ownerOnly(dir);
    }

    private Path file(String name) {
        if (!name.matches("[A-Za-z0-9._-]{1,64}")) throw new IllegalArgumentException("bad item name");
        return dir.resolve(name + ".sealed");
    }

    public void put(String name, byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, keys.get(true));              // the system picks a fresh random IV (Android Keystore requires this)
        c.updateAAD(("ghub:" + name).getBytes(StandardCharsets.UTF_8)); // a sealed item can't be moved under another name
        byte[] ct = c.doFinal(data), iv = c.getIV();
        byte[] out = new byte[1 + iv.length + ct.length];
        out[0] = (byte) iv.length; System.arraycopy(iv, 0, out, 1, iv.length); System.arraycopy(ct, 0, out, 1 + iv.length, ct.length);
        Path tmp = Files.createTempFile(dir, "w", ".tmp");
        Files.write(tmp, out);
        Files.move(tmp, file(name), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    }

    public byte[] get(String name) throws Exception {
        Path f = file(name);
        SecretKey k = keys.get(false);
        if (!Files.exists(f) || k == null) return null;
        byte[] in = Files.readAllBytes(f);
        int n = in[0];
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, k, new GCMParameterSpec(128, Arrays.copyOfRange(in, 1, 1 + n)));
        c.updateAAD(("ghub:" + name).getBytes(StandardCharsets.UTF_8));
        return c.doFinal(in, 1 + n, in.length - 1 - n);
    }

    public void remove(String name) throws Exception { Files.deleteIfExists(file(name)); }

    /** Permanent stop: delete the key, ask Google to cancel the tokens, then delete every stored file. */
    public void wipe(List<String> googleTokens) throws Exception {
        keys.destroy();
        if (googleTokens != null) for (String t : googleTokens) revokeGoogleToken(t);
        if (Files.exists(dir)) try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir)) { for (Path p : ds) Files.deleteIfExists(p); }
    }

    /** Ask Google to cancel an access or refresh token. Failures are ignored (the local copy is gone anyway). */
    public static void revokeGoogleToken(String token) {
        if (token == null || token.isEmpty()) return;
        try {
            HttpURLConnection c = (HttpURLConnection) new URL("https://oauth2.googleapis.com/revoke").openConnection();
            c.setRequestMethod("POST"); c.setDoOutput(true); c.setConnectTimeout(10_000); c.setReadTimeout(10_000);
            c.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
            try (OutputStream o = c.getOutputStream()) { o.write(("token=" + URLEncoder.encode(token, "UTF-8")).getBytes(StandardCharsets.UTF_8)); }
            c.getResponseCode();
        } catch (Exception ignored) { }
    }

    /** Ready-made key homes for each system. */
    public static final class KeyProviders {
        private KeyProviders() { }

        public static KeyProvider forThisSystem(Path dir) {
            String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
            if (os.contains("mac")) return macKeychain();
            if (os.contains("win")) return windowsDpapi(dir);
            return plainFile(dir);
        }

        static void ownerOnly(Path p) {
            try { Files.setPosixFilePermissions(p, PosixFilePermissions.fromString(Files.isDirectory(p) ? "rwx------" : "rw-------")); }
            catch (UnsupportedOperationException | java.io.IOException ignored) { /* Windows: the user's profile folder is already private */ }
        }

        static SecretKey newKey() throws Exception { KeyGenerator g = KeyGenerator.getInstance("AES"); g.init(256); return g.generateKey(); }

        /** Weakest: a key file that only this user account can read. */
        public static KeyProvider plainFile(Path dir) {
            Path f = dir.resolve("vault.key");
            return new KeyProvider() {
                public SecretKey get(boolean create) throws Exception {
                    if (Files.exists(f)) return new SecretKeySpec(Files.readAllBytes(f), "AES");
                    if (!create) return null;
                    SecretKey k = newKey(); Files.write(f, k.getEncoded()); ownerOnly(f); return k;
                }
                public void destroy() throws Exception { overwriteAndDelete(f); }
            };
        }

        /** Windows: the key file is sealed with DPAPI, so it opens only for the same Windows user on the same PC. */
        public static KeyProvider windowsDpapi(Path dir) {
            Path f = dir.resolve("vault.key.dpapi");
            return new KeyProvider() {
                public SecretKey get(boolean create) throws Exception {
                    if (Files.exists(f)) return new SecretKeySpec(Base64.getDecoder().decode(ps("Unprotect", new String(Files.readAllBytes(f), StandardCharsets.US_ASCII).trim())), "AES");
                    if (!create) return null;
                    SecretKey k = newKey();
                    Files.write(f, ps("Protect", Base64.getEncoder().encodeToString(k.getEncoded())).getBytes(StandardCharsets.US_ASCII));
                    return k;
                }
                public void destroy() throws Exception { overwriteAndDelete(f); }
            };
        }

        // The value goes in through an environment variable, never on the command line.
        private static String ps(String op, String b64) throws Exception {
            String script = "Add-Type -AssemblyName System.Security; [Convert]::ToBase64String([Security.Cryptography.ProtectedData]::" + op
                + "([Convert]::FromBase64String($env:GH_VAULT_IN), $null, 'CurrentUser'))";
            ProcessBuilder pb = new ProcessBuilder("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script);
            pb.environment().put("GH_VAULT_IN", b64);
            return run(pb);
        }

        /** Mac: the key lives in the login Keychain under "George Hub vault". */
        public static KeyProvider macKeychain() {
            final String svc = "george-hub-vault", acct = "george-hub";
            return new KeyProvider() {
                public SecretKey get(boolean create) throws Exception {
                    try { return new SecretKeySpec(Base64.getDecoder().decode(run(new ProcessBuilder("security", "find-generic-password", "-a", acct, "-s", svc, "-w"))), "AES"); }
                    catch (Exception notThere) {
                        if (!create) return null;
                        SecretKey k = newKey();
                        run(new ProcessBuilder("security", "add-generic-password", "-a", acct, "-s", svc, "-l", "George Hub vault", "-U",
                                               "-w", Base64.getEncoder().encodeToString(k.getEncoded())));
                        return k;
                    }
                }
                public void destroy() throws Exception {
                    try { run(new ProcessBuilder("security", "delete-generic-password", "-a", acct, "-s", svc)); } catch (Exception ignored) { }
                }
            };
        }

        private static String run(ProcessBuilder pb) throws Exception {
            pb.redirectErrorStream(false);
            Process p = pb.start();
            p.getOutputStream().close();
            String out;
            try (InputStream in = p.getInputStream(); ByteArrayOutputStream b = new ByteArrayOutputStream()) { in.transferTo(b); out = b.toString(StandardCharsets.UTF_8).trim(); }
            if (p.waitFor() != 0) throw new Exception("system key store refused (" + pb.command().get(0) + ")");
            return out;
        }

        static void overwriteAndDelete(Path f) throws Exception {
            if (!Files.exists(f)) return;
            byte[] junk = new byte[(int) Files.size(f)]; new java.security.SecureRandom().nextBytes(junk);
            Files.write(f, junk, StandardOpenOption.WRITE, StandardOpenOption.SYNC);
            Files.delete(f);
        }
    }
}
