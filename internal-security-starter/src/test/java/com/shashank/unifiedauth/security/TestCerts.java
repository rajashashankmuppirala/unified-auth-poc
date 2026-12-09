package com.shashank.unifiedauth.security;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Date;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

final class TestCerts {
    private TestCerts() { }

    record Pair(KeyPair keys, X509Certificate cert) { }

    /** subject text in BouncyCastle order; "O=uagp,OU=workload,CN=x" yields "CN=x,OU=workload,O=uagp" from getName() */
    static Pair make(String dn, String san) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(2048);
        KeyPair kp = g.generateKeyPair();
        X500Name name = new X500Name(dn);
        var b = new JcaX509v3CertificateBuilder(name, new BigInteger(64, new SecureRandom()), new Date(System.currentTimeMillis() - 60_000L), new Date(System.currentTimeMillis() + 86_400_000L), name, kp.getPublic());
        if (san != null) b.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(new GeneralName(GeneralName.dNSName, san)));
        return new Pair(kp, new JcaX509CertificateConverter().getCertificate(b.build(new JcaContentSignerBuilder("SHA256withRSA").build(kp.getPrivate()))));
    }

    static X509Certificate workload(String clientId) throws Exception { return make("O=uagp,OU=workload,CN=" + clientId, null).cert(); }
}
