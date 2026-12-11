/*
 * George Hub - Android only (API 26+). Keys live in the Android Keystore: they are made inside the phone's
 * secure hardware where it has one, and no app code can read them out, so a copied app folder is useless elsewhere.
 * NOT compiled or tested in the kit (it needs the Android SDK); test it inside the hub's Android project.
 *
 *   LocalVault vault = new LocalVault(context.getFilesDir().toPath().resolve("vault"), AndroidKeystoreKeys.vaultKey());
 *   String id   = AndroidKeystoreKeys.deviceId();
 *   String code = AndroidKeystoreKeys.activationCode("L-0001", "C-001", 216);   // the client sends you this
 *   AndroidKeystoreKeys.forgetAll();   // part of a permanent-stop wipe, after vault.wipe(...)
 */
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.spec.ECGenParameterSpec;

public final class AndroidKeystoreKeys {
    private static final String STORE = "AndroidKeyStore", VAULT = "george-hub-vault", DEVICE = "george-hub-device";
    private AndroidKeystoreKeys() { }

    private static KeyStore ks() throws Exception { KeyStore k = KeyStore.getInstance(STORE); k.load(null); return k; }

    /** AES-256-GCM key for LocalVault. The Keystore picks the IV itself, which LocalVault already allows for. */
    public static LocalVault.KeyProvider vaultKey() {
        return new LocalVault.KeyProvider() {
            public SecretKey get(boolean create) throws Exception {
                KeyStore k = ks();
                if (k.containsAlias(VAULT)) return (SecretKey) k.getKey(VAULT, null);
                if (!create) return null;
                KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE);
                g.init(new KeyGenParameterSpec.Builder(VAULT, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(256).build());
                return g.generateKey();
            }
            public void destroy() throws Exception { KeyStore k = ks(); if (k.containsAlias(VAULT)) k.deleteEntry(VAULT); }
        };
    }

    private static KeyPair devicePair() throws Exception {
        KeyStore k = ks();
        if (k.containsAlias(DEVICE)) return new KeyPair(k.getCertificate(DEVICE).getPublicKey(), (PrivateKey) k.getKey(DEVICE, null));
        KeyPairGenerator g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE);
        g.initialize(new KeyGenParameterSpec.Builder(DEVICE, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1")).setDigests(KeyProperties.DIGEST_SHA256).build());
        return g.generateKeyPair();
    }

    public static String deviceId() throws Exception { return DeviceKey.idFromSpki(devicePair().getPublic().getEncoded()); }

    public static String activationCode(String licenseId, String clientId, Integer build) throws Exception {
        return DeviceKey.activationCode(devicePair(), licenseId, clientId, "android", build);
    }

    public static void forgetAll() throws Exception {
        KeyStore k = ks();
        if (k.containsAlias(DEVICE)) k.deleteEntry(DEVICE);
        if (k.containsAlias(VAULT)) k.deleteEntry(VAULT);
    }
}
