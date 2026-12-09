package com.shashank.unifiedauth.tests.security;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * The credential patterns of AC-046 and SEC-006, shared by the leak tests: a JWT, a PAT, a bearer value, a PEM block, a private-key marker, and the VALUE of any secret the runner
 * knows (client secrets, store password, management credential, development passwords). Findings are returned as kinds only: the matched text is never reported or printed.
 */
public final class LeakScanner {

    private static final Pattern JWT = Pattern.compile("eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}(?:\\.[A-Za-z0-9_-]*)?");
    private static final Pattern PAT = Pattern.compile("pat_[0-9a-f]{16}_[A-Za-z0-9_-]{20,}");
    private static final Pattern BEARER = Pattern.compile("[Bb]earer\\s+[A-Za-z0-9._~+/=-]{20,}");
    private static final Pattern PEM = Pattern.compile("-----BEGIN [A-Z ]+-----");
    private static final String[] SECRET_ENV = {"GATEWAY_EXCHANGE_SECRET", "SERVICE_A_CLIENT_SECRET", "AUTOMATION_CLIENT_SECRET", "BFF_CLIENT_SECRET", "KEYCLOAK_AS_CLIENT_SECRET", "MANAGEMENT_PASSWORD",
            "USER_ALICE_PASSWORD", "USER_BOB_PASSWORD", "USER_VICTOR_PASSWORD", "USER_CAROL_PASSWORD", "USER_DANA_PASSWORD"};

    private final List<String> extraSecrets = new ArrayList<>();

    /** also look for this exact value (for example a session cookie value or a planted marker) */
    public LeakScanner alsoLookFor(String value) { if (value != null && value.length() >= 8) extraSecrets.add(value); return this; }

    /** @return the KINDS found, never the text */
    public List<String> scan(String text) {
        List<String> kinds = new ArrayList<>();
        if (text == null || text.isEmpty()) return kinds;
        if (JWT.matcher(text).find()) kinds.add("jwt");
        if (PAT.matcher(text).find()) kinds.add("pat");
        if (BEARER.matcher(text).find()) kinds.add("bearer value");
        if (PEM.matcher(text).find()) kinds.add("pem block");
        for (String name : SECRET_ENV) {
            String v = System.getenv(name);
            if (v != null && v.length() >= 8 && text.contains(v)) kinds.add("value of " + name);
        }
        for (String s : extraSecrets) if (text.contains(s)) kinds.add("planted or session value");
        return kinds;
    }
}
