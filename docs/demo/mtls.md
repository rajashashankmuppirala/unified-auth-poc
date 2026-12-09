# mTLS and certificate-bound token demonstrations

```bash
scripts/demo.sh certs                                          # identities and expiry of the generated certificates
scripts/demo.sh mtls                                           # mutual TLS cases
UAGP_BINDING=true scripts/start.sh && scripts/demo.sh binding  # certificate-bound tokens (RFC 8705)
```

## Mutual TLS (real output)

```
Tomcat (service-a), mutual TLS required
api-gateway certificate (workload CA, registered)    -> TLS accepted, HTTP 401   (a handshake without a token is then refused by the service)
service-b certificate (workload CA, other workload)  -> TLS accepted, HTTP 401
intruder certificate (workload CA, unregistered)     -> TLS accepted, HTTP 401
no client certificate                                -> REFUSED at the handshake
rogue certificate (untrusted CA)                     -> REFUSED at the handshake
expired certificate                                  -> REFUSED at the handshake

Authorization Server private listener, token endpoint
api-gateway certificate, client_id=api-gateway       -> TLS accepted, HTTP 400   (authenticated; the request itself is empty)
intruder certificate claiming client_id=api-gateway  -> TLS accepted, HTTP 401
service-b certificate claiming client_id=api-gateway -> TLS accepted, HTTP 401
no client certificate                                -> REFUSED at the handshake
```

## Certificate-bound tokens (real output, `UAGP_BINDING=true`)

```
The token carries cnf.x5t#S256 = IlO7k_4a…EuEWQ  = the gateway certificate thumbprint
api-gateway.p12   (the key pair that asked for the token)        -> HTTP 200
api-gateway-2.p12 (SAME identity, a different key pair)          -> HTTP 403
service-a.p12     (another registered workload)                  -> HTTP 403
intruder.p12      (trusted CA, unregistered workload)            -> HTTP 403
```

In unbound mode the second key pair with the same identity is accepted (200), because only the identity was proven; binding names the key. Trust model: [`../security/certificate-trust-model.md`](../security/certificate-trust-model.md). Tests: `MutualTlsIT`, `ExtendedCertificateIT`, `CertificateBindingIT`.
