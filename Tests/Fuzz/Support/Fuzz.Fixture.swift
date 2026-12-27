internal import IETF_RFC_1123
internal import IETF_RFC_5280
internal import IETF_RFC_7468
internal import IETF_RFC_9525
internal import ISO_8824_1
internal import NIST_FIPS_186
internal import TLS

extension Fuzz {
    enum Fixture {}
}

extension Fuzz.Fixture {
    static let root = """
        -----BEGIN CERTIFICATE-----
        MIIBdzCCARygAwIBAgIUR2n3WAZn4m705uYWuOcWdd0rWyAwCgYIKoZIzj0EAwIw
        GDEWMBQGA1UEAwwNVExTIFRlc3QgUm9vdDAgFw0yNjEyMTcwMzE0MzZaGA8yMTI2
        MTEyMzAzMTQzNlowGDEWMBQGA1UEAwwNVExTIFRlc3QgUm9vdDBZMBMGByqGSM49
        AgEGCCqGSM49AwEHA0IABKPPdou2y9EnQLkLPpMzhv6GxqFrdR5cbyQLXJaKpU0O
        acy616Rj9MIm1+pIVJfz7g1sKaKdLQFEhoSk00EvyyijQjBAMA8GA1UdEwEB/wQF
        MAMBAf8wDgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBQ4PfYF4U/5wKhssSe6YCSm
        mpQqYzAKBggqhkjOPQQDAgNJADBGAiEA40zmF6OPC3TBa5ru7afsURv5cOZv6Shk
        IXTG/rX1SY0CIQDE0RZOdA7t67/QBxax5SPhgqCiGlnAV+mdT5noHBxKtQ==
        -----END CERTIFICATE-----
        """

    static let intermediate = """
        -----BEGIN CERTIFICATE-----
        MIIBoDCCAUWgAwIBAgIRAKNA+JkSYLQ6ag5bdG9eQCYwCgYIKoZIzj0EAwIwGDEW
        MBQGA1UEAwwNVExTIFRlc3QgUm9vdDAgFw0yNjEyMTcwMzE0MzZaGA8yMTI2MTEy
        MzAzMTQzNlowIDEeMBwGA1UEAwwVVExTIFRlc3QgSW50ZXJtZWRpYXRlMFkwEwYH
        KoZIzj0CAQYIKoZIzj0DAQcDQgAEvCHsKMDpk9HrO7CGLXmJpVB18lR60Q6eHECB
        zDp634SNreW7VvnaBmKBmX2lHwcWYLFWe8pO2SHgZcOvZRD1uaNmMGQwEgYDVR0T
        AQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFCn4vu0Rr/hj
        9PYCOoyaOeaSiJLEMB8GA1UdIwQYMBaAFDg99gXhT/nAqGyxJ7pgJKaalCpjMAoG
        CCqGSM49BAMCA0kAMEYCIQDnGIsUVhudPAMRhV/gl2ipfHEfkpHgFVk2aZ/QBKPs
        BQIhAKzuq631WilBfXnh1j5JM/luoGs6wvLeK70DbSBEcFge
        -----END CERTIFICATE-----
        """

    static let leaf = """
        -----BEGIN CERTIFICATE-----
        MIIBxTCCAWugAwIBAgIQVsAgGegIu0NJh3CcbbIhcTAKBggqhkjOPQQDAjAgMR4w
        HAYDVQQDDBVUTFMgVGVzdCBJbnRlcm1lZGlhdGUwIBcNMjYxMjE3MDMxNDM2WhgP
        MjEyNjExMjMwMzE0MzZaMBYxFDASBgNVBAMMC3NlcnZlci50ZXN0MFkwEwYHKoZI
        zj0CAQYIKoZIzj0DAQcDQgAEp5A0I/TXPObwVuV4ugyTSmu2FQD+kDroc1TvqDuL
        PB+sFRJCZ0uLX3pkPkju4tj0Y300jJ9DjJUSrHvHWg2ePaOBjjCBizAMBgNVHRMB
        Af8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAdBgNV
        HQ4EFgQU7Hnoa/qu1dyoaJWUNxabfmbFRPowHwYDVR0jBBgwFoAUKfi+7RGv+GP0
        9gI6jJo55pKIksQwFgYDVR0RBA8wDYILc2VydmVyLnRlc3QwCgYIKoZIzj0EAwID
        SAAwRQIhAL2kv+yOYBXAK4jL7zHyrkNnuOvsJlCnQNuDn14bLdE2AiAFl/PgRlJD
        K3sumCbHM32qk6/yDB+c7DRrAXFHvRwM6Q==
        -----END CERTIFICATE-----
        """

    static let leafKey = """
        -----BEGIN PRIVATE KEY-----
        MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgfE81ICK82f0yIV1O
        bPiEwSkVcFAGU9Fmop4+GYD25BKhRANCAASnkDQj9Nc85vBW5Xi6DJNKa7YVAP6Q
        OuhzVO+oO4s8H6wVEkJnS4tfemQ+SO7i2PRjfTSMn0OMlRKse8daDZ49
        -----END PRIVATE KEY-----
        """

    static func der(_ pem: Swift.String) -> [UInt8] {
        do {
            return try IETF.RFC.`7468`.Message(ascii: pem).contents
        } catch {
            preconditionFailure("a fixture is no PEM message")
        }
    }

    static func certificate(_ pem: Swift.String) -> IETF.RFC.`5280`.Certificate {
        do {
            return try IETF.RFC.`5280`.Certificate(derEncoded: der(pem))
        } catch {
            preconditionFailure("a fixture is no certificate")
        }
    }

    static let leafSigned: [UInt8] = certificate(leaf).tbsCertificateBytes

    static func identity() -> TLS.Client.Identity {
        do {
            return try TLS.Client.Identity(chain: Array(leaf.utf8), key: Array(leafKey.utf8))
        } catch {
            preconditionFailure("the fixture identity is refused")
        }
    }

    static func time() -> IETF.RFC.`5280`.Time? {
        do {
            return try IETF.RFC.`5280`.Time(
                ISO.`8824`.`1`.GeneralizedTime(year: 2027, month: 1, day: 1, hours: 0, minutes: 0, seconds: 0, fractionalSeconds: 0)
            )
        } catch {
            preconditionFailure("the fixture time is refused")
        }
    }

    static func reference() -> IETF.RFC.`9525`.Reference {
        do {
            return .dns(try IETF.RFC.`1123`.Domain("server.test"))
        } catch {
            preconditionFailure("the fixture name is refused")
        }
    }
}
