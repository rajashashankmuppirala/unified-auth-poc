import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.security.cert.*;
import java.util.*;
import javax.security.auth.x500.X500Principal;

/** Asserts chains, SANs, key usages, validity, and trust separation of the development certificates (T016). */
public class Verify {
    static int failures = 0;
    static String pw; static Path out;
    static final String SERVER_AUTH = "1.3.6.1.5.5.7.3.1", CLIENT_AUTH = "1.3.6.1.5.5.7.3.2";

    static void check(boolean ok, String what) {
        System.out.println((ok ? "  PASS  " : "  FAIL  ") + what);
        if (!ok) failures++;
    }
    static KeyStore load(String rel) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(out.resolve(rel))) { ks.load(in, pw.toCharArray()); }
        return ks;
    }
    static X509Certificate pem(String name) throws Exception {
        try (InputStream in = Files.newInputStream(out.resolve("public/" + name + ".pem"))) {
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
    }
    static X509Certificate leaf(String rel, String alias) throws Exception { return (X509Certificate) load(rel).getCertificate(alias); }

    /** true when the leaf validates (chain, dates) to the given trust anchor */
    static boolean validates(X509Certificate leaf, X509Certificate anchor) {
        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            CertPath path = cf.generateCertPath(List.of(leaf));
            PKIXParameters p = new PKIXParameters(Set.of(new TrustAnchor(anchor, null)));
            p.setRevocationEnabled(false);
            CertPathValidator.getInstance("PKIX").validate(path, p);
            return true;
        } catch (Exception e) { return false; }
    }
    static Set<String> sans(X509Certificate c) throws Exception {
        Set<String> s = new TreeSet<>();
        Collection<List<?>> names = c.getSubjectAlternativeNames();
        if (names != null) for (List<?> n : names) if ((Integer) n.get(0) == 2) s.add((String) n.get(1));
        return s;
    }
    static void server(String rel, String alias, Set<String> expectSans, X509Certificate serverCa, X509Certificate workloadCa) throws Exception {
        X509Certificate c = leaf(rel, alias);
        System.out.println(rel + " [" + alias + "]");
        check(validates(c, serverCa), "chains to the server CA");
        check(!validates(c, workloadCa), "does NOT chain to the workload CA");
        List<String> eku = c.getExtendedKeyUsage();
        check(eku != null && eku.contains(SERVER_AUTH) && !eku.contains(CLIENT_AUTH), "extended key usage is serverAuth only");
        check(sans(c).equals(new TreeSet<>(expectSans)), "SANs equal " + new TreeSet<>(expectSans));
    }
    static void workload(String rel, String alias, String id, X509Certificate workloadCa, X509Certificate serverCa) throws Exception {
        X509Certificate c = leaf(rel, alias);
        System.out.println(rel + " [" + alias + "]");
        check(validates(c, workloadCa), "chains to the workload CA");
        check(!validates(c, serverCa), "does NOT chain to the server CA");
        List<String> eku = c.getExtendedKeyUsage();
        check(eku != null && eku.contains(CLIENT_AUTH) && !eku.contains(SERVER_AUTH), "extended key usage is clientAuth only");
        check(c.getSubjectX500Principal().getName(X500Principal.RFC2253).equals("CN=" + id + ",OU=workload,O=uagp"),
              "subject DN is CN=" + id + ",OU=workload,O=uagp");
    }
    static void trust(String rel, String... expectAliases) throws Exception {
        KeyStore ks = load(rel);
        List<String> got = Collections.list(ks.aliases()); Collections.sort(got);
        List<String> exp = new ArrayList<>(List.of(expectAliases)); Collections.sort(exp);
        check(got.equals(exp), rel + " trusts exactly " + exp);
    }

    public static void main(String[] a) throws Exception {
        out = Paths.get(a[0]); pw = a[1];
        X509Certificate serverCa = pem("server-ca"), workloadCa = pem("workload-ca"), rogueCa = pem("rogue-ca");
        server("gateway/server.p12", "gateway", Set.of("app-a.uagp.test", "app-b.uagp.test", "bff.uagp.test"), serverCa, workloadCa);
        server("auth/public.p12", "auth-public", Set.of("auth.uagp.test"), serverCa, workloadCa);
        server("auth/private.p12", "auth-private", Set.of("auth.uagp.internal"), serverCa, workloadCa);
        server("idp/server.p12", "idp", Set.of("idp.uagp.test"), serverCa, workloadCa);
        server("tomcat/server.p12", "tomcat", Set.of("tomcat.uagp.internal"), serverCa, workloadCa);
        workload("gateway/client.p12", "api-gateway", "api-gateway", workloadCa, serverCa);
        workload("tests/api-gateway-2.p12", "api-gateway-2", "api-gateway", workloadCa, serverCa);
        workload("tomcat/client-service-a.p12", "service-a", "service-a", workloadCa, serverCa);
        workload("tests/service-b.p12", "service-b", "service-b", workloadCa, serverCa);
        workload("tests/intruder.p12", "intruder", "intruder", workloadCa, serverCa);

        System.out.println("two gateway certificates");
        X509Certificate g1 = leaf("gateway/client.p12", "api-gateway"), g2 = leaf("tests/api-gateway-2.p12", "api-gateway-2");
        check(g1.getSubjectX500Principal().equals(g2.getSubjectX500Principal()), "share one subject DN");
        check(!g1.getPublicKey().equals(g2.getPublicKey()), "have different key pairs");

        System.out.println("negative certificates");
        X509Certificate rogue = leaf("tests/rogue.p12", "rogue"), expired = leaf("tests/expired.p12", "expired");
        check(validates(rogue, rogueCa) && !validates(rogue, workloadCa), "rogue: signed by the untrusted CA, refused by the workload CA");
        check(rogue.getSubjectX500Principal().getName(X500Principal.RFC2253).equals("CN=api-gateway,OU=workload,O=uagp"), "rogue spoofs the gateway DN");
        check(expired.getNotAfter().before(new Date()), "expired: notAfter is in the past (" + expired.getNotAfter() + ")");
        check(!validates(expired, workloadCa), "expired: refused by path validation");
        check(expired.getSubjectX500Principal().equals(g1.getSubjectX500Principal()), "expired shares the gateway DN");

        System.out.println("validity of valid certificates");
        long day = 86_400_000L, now = System.currentTimeMillis();
        for (X509Certificate c : List.of(leaf("gateway/server.p12", "gateway"), g1, leaf("tomcat/client-service-a.p12", "service-a")))
            check(c.getNotBefore().getTime() <= now && c.getNotAfter().getTime() - now > 30 * day, c.getSubjectX500Principal().getName() + " is valid for more than 30 more days");

        System.out.println("trust stores contain only the CA each component needs");
        trust("tomcat/truststore-workload-ca.p12", "workload-ca");
        trust("auth/truststore-workload-ca.p12", "workload-ca");
        trust("gateway/truststore-server-ca.p12", "server-ca");
        trust("auth/truststore-server-ca.p12", "server-ca");
        trust("tomcat/truststore-server-ca.p12", "server-ca");

        System.out.println("CA private keys are not in component folders");
        try (var s = Files.walk(out)) {
            long leaked = s.filter(p -> p.toString().endsWith(".p12") && !p.toString().contains("/_ca/") ).filter(p -> {
                try { KeyStore ks = KeyStore.getInstance("PKCS12"); ks.load(Files.newInputStream(p), pw.toCharArray());
                      for (String al : Collections.list(ks.aliases())) if (ks.isKeyEntry(al) && ((X509Certificate) ks.getCertificate(al)).getBasicConstraints() >= 0) return true;
                      return false; } catch (Exception e) { return false; } }).count();
            check(leaked == 0, "no CA key entries outside _ca");
        }
        System.out.println(failures == 0 ? "ALL CHECKS PASSED" : failures + " CHECK(S) FAILED");
        System.exit(failures == 0 ? 0 : 1);
    }
}
