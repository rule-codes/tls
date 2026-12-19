# tls

Use this package when you need a TLS 1.3 client, with a narrow TLS 1.2 for servers that cannot do 1.3, over any byte stream, such as a connection of rule-codes/socket: it runs the handshake, checks the server's certificate chain and host name, and then gives a stream of application data. It is a composition of the rule-codes standards for TLS (RFC 8446, 6066, 7301; for 1.2, RFC 5246, 5288, 5289, 8422, 7627, 5746), certificates (RFC 5280, 5480, 3279, 5758, 7468, 9525) and their algorithms (X25519 and P-256 key agreement, HKDF, AES-128-GCM, SHA-2, RSA, P-256 and P-384 verification).

Class: composition.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €1,000 a year.

## Install

- `.package(url: "https://github.com/rule-codes/tls", branch: "main")`
- `.product(name: "TLS", package: "tls")`

## Products

- `TLS` (library)
- `TLS Security` (library)

## Platforms

- macOS 27
- iOS 27
- tvOS 27
- watchOS 27
- visionOS 27

## Laws

- The client's first ClientHello offers TLS 1.3 and TLS 1.2, and 1.3 wins when the server can do it. For 1.3 it offers the cipher suite TLS_AES_128_GCM_SHA256 only, and the key exchange groups X25519 and secp256r1 (P-256), in that order (RFC 8446 section 9.1). Its first ClientHello holds a key share for each, and it finishes with the group the server picks, so a server never needs a HelloRetryRequest to ask for a group; one P-256 share costs about 0.6 ms on Linux. A server that sends a HelloRetryRequest anyway, which it would do only to ask for a cookie, or that picks another suite or version, gets a fatal alert.
- TLS 1.2 is narrow: ECDHE with X25519 or P-256, and AES-128-GCM with the suites TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (0xC02B) and TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xC02F) only (RFC 5289, 5288, 8422). There is no RSA key exchange, no CBC, no SHA-1 signature, no compression, no renegotiation and no session resumption. The client offers `ec_point_formats` with `uncompressed` only. The ServerKeyExchange may be signed with the schemes of the CertificateVerify below, or with rsa_pkcs1_sha256, rsa_pkcs1_sha384 or rsa_pkcs1_sha512, which 1.2 allows and 1.3 does not; its scheme must suit the suite's certificate.
- In TLS 1.2 the client requires the extended master secret (RFC 7627) and refuses a server without it with a fatal alert. It sends the renegotiation indication (RFC 5746), and a HelloRequest after the handshake gets the fatal alert no_renegotiation. When a server answers with 1.2, the client checks the downgrade mark of RFC 8446 section 4.1.3 in the server random, and a mark gets a fatal alert. After a failure the client never tries again with a lower version.
- The certificate chain and the host name are checked the same way in 1.2 as in 1.3.
- The P-256 shared secret is the ECC CDH primitive of nist-sp-800-56a. The private scalar is fresh for each connection: 32 bytes from `TLS.Client.random`, drawn again until they are a scalar in [1, n − 1]. A server's P-256 point that is not on the curve gets a fatal alert.
- `TLS.Client.connect(_:to:)` takes a `Stream.Duplex` and the identity the server must prove, an `IETF.RFC.9525.Reference`. The stream may already have carried bytes of another protocol, such as PostgreSQL's SSLRequest: the client reads nothing before it sends its ClientHello. For a DNS name it sends that name with SNI (RFC 6066); for an address it sends no SNI. It offers the protocols of `TLS.Client.protocols` with ALPN, `http/1.1` by default, and no ALPN when the list is empty; `TLS.Connection.negotiated` is the one the server selected. A server that selects a protocol the client did not offer gets a fatal alert.
- `TLS.Client.verification` is `.trusted(TLS.Trust)` or `.unverified`. Trusted, the client checks the chain and the name as the next law says. Unverified, it encrypts but reads only the leaf certificate, to check the CertificateVerify with its key; it checks no chain, no name and no time.
- The server's chain is built from the leaf, issuer by issuer, until a trust anchor names the issuer; it is then validated as RFC 5280 section 6.1 says, at the time `TLS.Client.time` gives. The leaf must name the reference identity in its subjectAltName (RFC 9525); the common name is never read. Certificates may be signed with ECDSA over P-256 or P-384 with SHA-256, SHA-384 or SHA-512, or with RSA (PKCS #1 v1.5 with SHA-256, SHA-384 or SHA-512, or PSS). The CertificateVerify may be signed with ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384, or RSA-PSS with SHA-256 or SHA-384.
- When the handshake fails, the client sends the fatal alert that names the cause, closes the stream and throws. `TLS.Failure` is either a failure of the stream below, or a `TLS.Error`. A refused chain is `TLS.Error.certificate`, with the reason as a `TLS.Trust.Error`.
- `TLS.Trust(pem:)` reads trusted roots from PEM text the caller gives (RFC 7468), such as a root file of a database server. `TLS.Trust.platform()` reads the first of `TLS.Trust.bundles` that exists, a PEM file of the platform's trusted roots. A certificate in it that does not decode is left out.
- On macOS, `TLS.Trust.system()` in the product `TLS Security` reads the roots of the system trust store with Apple's Security framework (`SecTrustCopyAnchorCertificates`). That store holds roots that `/etc/ssl/cert.pem` lacks, so a client on macOS takes `system()` and falls back to `platform()` only when the store cannot be read. Roots that an administrator or user added, and their distrust settings, are not read. A certificate that does not decode is left out. Security is imported in `TLS Security` alone.
- `TLS.Connection.stream` is a `Stream.Duplex` again, of a `TLS.Reader` and a `TLS.Writer`, so one task can read while another writes. It keeps every law of `Stream.Laws`, and the tests run them.
- The reader's end is the server's `close_notify`. A stream that ends without it throws `TLS.Error.cut`, in 1.2 as in 1.3. The writer's `finish` sends `close_notify`; a writer that is closed or dropped sends none, so the server sees a cut.
- In TLS 1.3, the reader drops session tickets and follows a key update. One that asks for an answer is answered by the writer before its next data, once for any number of requests. After a fatal alert, received or caused, the writer throws the same error and sends no more data; when it closes, it sends the alert that names the cause.
- The client's randomness comes from `TLS.Client.random`, the platform's source by default. The client offers no session resumption and no early data.
- `TLS.Client.identity` is the client's certificate chain and private key, for a server that asks for a client certificate (RFC 8446 sections 4.3.2, 4.4.2 and 4.4.3). To a CertificateRequest whose signature_algorithms hold ecdsa_secp256r1_sha256, the client answers with that chain and a CertificateVerify signed with that scheme, deterministically (RFC 6979). Without an identity, or when the server accepts no such signature, it answers with an empty Certificate; in TLS 1.2 the identity is not used, and the client always answers a CertificateRequest with an empty Certificate; a server that requires a certificate then sends an alert, which the reader throws. `TLS.Client.Identity(chain:key:)` reads the chain (label CERTIFICATE, leaf first) and the key (PRIVATE KEY, RFC 5958, or EC PRIVATE KEY, RFC 5915) from PEM text. Only a P-256 key is used: another key throws `TLS.Client.Identity.Error.unsupported` with its kind, and a key that is not the leaf's throws `.mismatch`.

## Interface

### TLS

- `TLS` (enum)
- `TLS.Client` (struct)
- `TLS.Client.Identity` (struct)
- `TLS.Client.Identity.Error` (enum)
- `TLS.Client.Identity.Kind` (enum)
- `TLS.Client.Verification` (enum)
- `TLS.Clock` (enum)
- `TLS.Connection` (struct)
- `TLS.Entropy` (struct)
- `TLS.Error` (enum)
- `TLS.Failure` (typealias)
- `TLS.Reader` (struct)
- `TLS.Trust` (struct)
- `TLS.Trust.Error` (enum)
- `TLS.Writer` (struct)
