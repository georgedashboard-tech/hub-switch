/*
 * George Hub - device identity for the desktop app (Java 11+). Android uses AndroidKeystoreKeys instead.
 * Each install makes its own key pair. The private half is stored sealed inside LocalVault, whose key sits in the
 * Mac Keychain / Windows DPAPI, so copying the app folder to another PC does not copy the identity.
 * The device ID is a short hash of the public half, so it holds nothing personal.
 *
 *   DeviceKey d = new DeviceKey(vault);
 *   String id   = d.deviceId();                                         // e.g. D-3f9a-0c41-77be-12d0
 *   String code = d.activationCode("L-0001", "C-001", "windows", 216);  // the client sends you this; read it with tools/read-activation.html
 *
 * A permanent stop runs vault.wipe(), which deletes this key too, so the next install is a new device.
 */
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;

public final class DeviceKey {
    private final LocalVault vault;
    private KeyPair kp;

    public DeviceKey(LocalVault vault) { this.vault = vault; }

    private KeyPair pair() throws Exception {
        if (kp != null) return kp;
        byte[] priv = vault.get("device-key"), pub = vault.get("device-pub");
        KeyFactory f = KeyFactory.getInstance("EC");
        if (priv != null && pub != null) {
            kp = new KeyPair(f.generatePublic(new X509EncodedKeySpec(pub)), f.generatePrivate(new PKCS8EncodedKeySpec(priv)));
        } else {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC"); g.initialize(new ECGenParameterSpec("secp256r1"));
            kp = g.generateKeyPair();
            vault.put("device-key", kp.getPrivate().getEncoded());
            vault.put("device-pub", kp.getPublic().getEncoded());
        }
        return kp;
    }

    public static String idFromSpki(byte[] spki) throws Exception {
        byte[] h = MessageDigest.getInstance("SHA-256").digest(spki);
        StringBuilder s = new StringBuilder(); for (int i = 0; i < 8; i++) s.append(String.format("%02x", h[i]));
        return "D-" + s.substring(0, 4) + "-" + s.substring(4, 8) + "-" + s.substring(8, 12) + "-" + s.substring(12, 16);
    }

    public String deviceId() throws Exception { return idFromSpki(pair().getPublic().getEncoded()); }

    /** Same "GHA1." code as the web version, signed by the device key so it can't be edited on the way. */
    public String activationCode(String licenseId, String clientId, String platform, Integer build) throws Exception {
        return activationCode(pair(), licenseId, clientId, platform, build);
    }

    static String activationCode(KeyPair kp, String licenseId, String clientId, String platform, Integer build) throws Exception {
        Base64.Encoder u = Base64.getUrlEncoder().withoutPadding();
        String body = "{\"v\":1,\"lic\":" + q(licenseId) + ",\"client\":" + q(clientId) + ",\"device\":" + q(idFromSpki(kp.getPublic().getEncoded()))
            + ",\"platform\":" + q(platform) + ",\"build\":" + (build == null ? "null" : build.toString())
            + ",\"pub\":" + q(u.encodeToString(kp.getPublic().getEncoded())) + ",\"at\":" + q(Instant.now().toString()) + "}";
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        Signature s = Signature.getInstance("SHA256withECDSA"); s.initSign(kp.getPrivate()); s.update(bytes);
        return "GHA1." + u.encodeToString(bytes) + "." + u.encodeToString(derToRaw(s.sign()));
    }

    private static String q(String s) {
        if (s == null) return "null";
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) { if (c == '"' || c == '\\') b.append('\\'); if (c < 0x20) b.append(String.format("\\u%04x", (int) c)); else b.append(c); }
        return b.append('"').toString();
    }

    /** Java signs ECDSA as DER; the web side (read-activation.html) wants raw r||s, 64 bytes for P-256. */
    static byte[] derToRaw(byte[] der) {
        int p = 2; if ((der[1] & 0x80) != 0) p += der[1] & 0x7f;
        byte[] out = new byte[64];
        for (int part = 0; part < 2; part++) {
            if (der[p++] != 0x02) throw new IllegalArgumentException("bad signature");
            int len = der[p++];
            byte[] v = Arrays.copyOfRange(der, p, p + len); p += len;
            int skip = 0; while (v.length - skip > 32 && v[skip] == 0) skip++;
            System.arraycopy(v, skip, out, part * 32 + 32 - (v.length - skip), v.length - skip);
        }
        return out;
    }
}
