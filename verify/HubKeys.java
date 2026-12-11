/*
 * George Hub - the two PUBLIC switch keys and the switch file links (desktop app and Android).
 * Not secret: safe to ship inside the app. Made on George's Mac on 2026-12-11 with make-keys.sh.
 *
 *   SwitchVerifier v = new SwitchVerifier(HubKeys.publicKeys(), HubKeys.recoveryKeyIds(), store);
 *   SwitchVerifier.Result r = v.check(HubKeys.urls(), licenseId, clientId, deviceId, platform, build, 72);
 *
 * If a key is ever replaced, change it here and ship an update.
 */
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class HubKeys {
    private HubKeys() {}

    /** Main key: signs every switch file. */
    public static final String MAIN_PUBLIC_PEM =
        "-----BEGIN PUBLIC KEY-----\n" +
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7Yuk5hoxG/bHWs6AMBjlphLtim/H\n" +
        "/DGcFOclEfD/Bv6XQv3ExGxbpnrcFm5OER3Q5BEYkXhKhFeUHad4gyvwGA==\n" +
        "-----END PUBLIC KEY-----\n";

    /** Recovery key: kept offline, only used to revoke a lost or stolen main key. */
    public static final String RECOVERY_PUBLIC_PEM =
        "-----BEGIN PUBLIC KEY-----\n" +
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIZx5ysKfaM2bnUnfkAPJ5/MDP7cf\n" +
        "4zE+TDXbF1xu+iaFA19ttMNo3IYf+v4ovkMwtAY7tderryxlaYY/LriPdA==\n" +
        "-----END PUBLIC KEY-----\n";

    public static final String GITHUB_URL =
        "https://raw.githubusercontent.com/georgedashboard-tech/hub-switch/main/hub-switch.json";
    /** Second link (mirror): set it once decision 7 in the plan is made. Null means none yet. */
    public static final String MIRROR_URL = null;

    public static Map<String, String> publicKeys() {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("hub-1", MAIN_PUBLIC_PEM);
        m.put("hub-r", RECOVERY_PUBLIC_PEM);
        return Collections.unmodifiableMap(m);
    }

    public static Set<String> recoveryKeyIds() {
        return Collections.unmodifiableSet(new HashSet<>(Collections.singletonList("hub-r")));
    }

    public static List<String> urls() {
        List<String> l = new ArrayList<>();
        l.add(GITHUB_URL);
        if (MIRROR_URL != null) l.add(MIRROR_URL);
        return Collections.unmodifiableList(l);
    }
}
