import IETF_RFC_5280
import IETF_RFC_7468
import ISO_8825_1
import TLS

extension TLS.Fixture {
    static let revocationRoot = """
        -----BEGIN CERTIFICATE-----
        MIIBozCCAUmgAwIBAgIUR6xQomDw04eEg0roX9ywzmXQLBswCgYIKoZIzj0EAwIw
        HjEcMBoGA1UEAwwTVExTIFJldm9jYXRpb24gUm9vdDAgFw0yNjEyMjUwMjM0NTda
        GA8yMTI2MTIwMTAyMzQ1N1owHjEcMBoGA1UEAwwTVExTIFJldm9jYXRpb24gUm9v
        dDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABPVaW0Yo+ADyD8xVfSw/kz6LUrjg
        GOAgfwhcATN0NQC1swJbOU7jrd+RhClZOxj2BapsV3nSkOXZiGtDSm582uCjYzBh
        MB0GA1UdDgQWBBQQXCuZKs9IK9xGKdov1wFz0SMHeTAfBgNVHSMEGDAWgBQQXCuZ
        Ks9IK9xGKdov1wFz0SMHeTAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIB
        BjAKBggqhkjOPQQDAgNIADBFAiEA+/Z1XcOtOvS+3I9KacwBN68GwInG3q9i6+6d
        usC/ZmsCIFyFuh1pcKGTFQ+4zJ5gVOovtK+hh4A+7TnudDoq3OTA
        -----END CERTIFICATE-----
        """

    static let revocationLeaf = """
        -----BEGIN CERTIFICATE-----
        MIIBtTCCAVugAwIBAgICEAEwCgYIKoZIzj0EAwIwHjEcMBoGA1UEAwwTVExTIFJl
        dm9jYXRpb24gUm9vdDAgFw0yNjEyMjUwMjM0NTdaGA8yMTI2MTIwMTAyMzQ1N1ow
        FjEUMBIGA1UEAwwLc2VydmVyLnRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC
        AAQTn0WsbwJDcJXX8B8qk+4HwJWhalhzTHUVQZgdsPjoAiqoWeqGFOck8+6uJu5Q
        lkxS/U26IC9uN32G5xZbS/zno4GOMIGLMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/
        BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMBYGA1UdEQQPMA2CC3NlcnZlci50
        ZXN0MB8GA1UdIwQYMBaAFBBcK5kqz0gr3EYp2i/XAXPRIwd5MB0GA1UdDgQWBBSm
        LVhSt+C5SoQEDJMvJ7xtUHUbLjAKBggqhkjOPQQDAgNIADBFAiBHWybZo1o0Pszt
        RlGqs1sN/aLKeooBkR43Nx8oVAmcgAIhAKvkbO5PuyDqc9+VxJIWbQaKvv3x0pqr
        jAoEjXzwQ0HN
        -----END CERTIFICATE-----
        """

    static let emptyList = """
        -----BEGIN X509 CRL-----
        MIHaMIGAAgEBMAoGCCqGSM49BAMCMB4xHDAaBgNVBAMME1RMUyBSZXZvY2F0aW9u
        IFJvb3QXDTI2MTIwMTAwMDAwMFoYDzIxMjYwMTAxMDAwMDAwWqAvMC0wHwYDVR0j
        BBgwFoAUEFwrmSrPSCvcRinaL9cBc9EjB3kwCgYDVR0UBAMCAQEwCgYIKoZIzj0E
        AwIDSQAwRgIhAPYdxb2zENG+XjXMYNhbtxI4mTZABQ0xbXv78K1yUiVYAiEAvSOi
        qeVsDFOhVWcuRklXFoImqA423630WPIzVv9vUVY=
        -----END X509 CRL-----
        """

    static let revokingList = """
        -----BEGIN X509 CRL-----
        MIHvMIGXAgEBMAoGCCqGSM49BAMCMB4xHDAaBgNVBAMME1RMUyBSZXZvY2F0aW9u
        IFJvb3QXDTI2MTIwMTAwMDAwMFoYDzIxMjYwMTAxMDAwMDAwWjAVMBMCAhABFw0y
        NjEyMjUwMjM0NTdaoC8wLTAfBgNVHSMEGDAWgBQQXCuZKs9IK9xGKdov1wFz0SMH
        eTAKBgNVHRQEAwIBAjAKBggqhkjOPQQDAgNHADBEAiAg58uvQAccZDHdpRdHTO1m
        fcOmQB4Eo/FA6uuDhEtbKAIgCDkla+RGiPUUZMN3iHB/S5S13Xgv7DBs5vhjaCKD
        Y1U=
        -----END X509 CRL-----
        """

    static func list(_ pem: Swift.String) throws -> IETF.RFC.`5280`.CertificateList {
        try IETF.RFC.`5280`.CertificateList(derEncoded: IETF.RFC.`7468`.Message(ascii: pem).contents)
    }
}
