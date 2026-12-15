import IETF_RFC_5280
import IETF_RFC_7468
import ISO_8824
import ISO_8825
import Random
import TLS

extension TLS {
    enum Fixture {}
}

extension TLS.Fixture {
    static let root = """
        -----BEGIN CERTIFICATE-----
        MIIBljCCAT2gAwIBAgIUYP9T6GvN1A0o94hF7HcKn07BcNQwCgYIKoZIzj0EAwIw
        GDEWMBQGA1UEAwwNVExTIFRlc3QgUm9vdDAgFw0yNjEyMTUxMTU4MjhaGA8yMTI2
        MTEyMTExNTgyOFowGDEWMBQGA1UEAwwNVExTIFRlc3QgUm9vdDBZMBMGByqGSM49
        AgEGCCqGSM49AwEHA0IABAaIy5lrLVCFSWt8NeisAN9bCtJpUAkEw4xSg/AbhnLo
        2KmK6qH6BaI2VjDGMqSicWnHAbXPC6ZsKN0oTti+fgqjYzBhMB0GA1UdDgQWBBTJ
        Qe5u9xWxxmh7zugi/2BvbVJ9mDAfBgNVHSMEGDAWgBTJQe5u9xWxxmh7zugi/2Bv
        bVJ9mDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQD
        AgNHADBEAiArLt5uhpXUjLFyFyWIR84rgEDplr8njRkVL9OGlARA6AIgbsHxVlgO
        adNpyKwXzBK0iaP7p1NLKvxFzXYAM3fPX08=
        -----END CERTIFICATE-----
        """

    static let intermediate = """
        -----BEGIN CERTIFICATE-----
        MIIBozCCAUigAwIBAgIUKI4WYpFfixOAvqY5DMoNkoMTg+IwCgYIKoZIzj0EAwIw
        GDEWMBQGA1UEAwwNVExTIFRlc3QgUm9vdDAgFw0yNjEyMTUxMTU4MjhaGA8yMTI2
        MTEyMTExNTgyOFowIDEeMBwGA1UEAwwVVExTIFRlc3QgSW50ZXJtZWRpYXRlMFkw
        EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEX4AEZWGdPK84c7wEXHOvJ8SefnrdnO7j
        STpwq06ow8k2zJ4Qrx3iibugQn8HyM79gHA7x2l4N4TFlTyhHWlJFqNmMGQwEgYD
        VR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFFSW6bSu
        IQ9gfwWDonycJyDqFeQLMB8GA1UdIwQYMBaAFMlB7m73FbHGaHvO6CL/YG9tUn2Y
        MAoGCCqGSM49BAMCA0kAMEYCIQCcV2+n9ATzIzO+kMZ1HDPw+H6tNOruFLkUYLe4
        WTdATQIhAJPFWcr/r33pNQnGSkJhtoJn2skBJ1N7U7CZ9WB2Rbdl
        -----END CERTIFICATE-----
        """

    static let leaf = """
        -----BEGIN CERTIFICATE-----
        MIIByTCCAW+gAwIBAgIUCrTZg9Uir+aWRHkzKzeJNPpnOoUwCgYIKoZIzj0EAwIw
        IDEeMBwGA1UEAwwVVExTIFRlc3QgSW50ZXJtZWRpYXRlMCAXDTI2MTIxNTExNTgy
        OFoYDzIxMjYxMTIxMTE1ODI4WjAWMRQwEgYDVQQDDAtzZXJ2ZXIudGVzdDBZMBMG
        ByqGSM49AgEGCCqGSM49AwEHA0IABFGCM0JFKrkJaR8tJsUkfwyURuQX6r0SPywP
        ckyxCuxGbylxIU7udZ41z7cR6CABFobt+qYD3u+bVEwRi+vmBc+jgY4wgYswDAYD
        VR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEw
        FgYDVR0RBA8wDYILc2VydmVyLnRlc3QwHQYDVR0OBBYEFIttYGe3q6fqr3j2PK0j
        DPgijJGrMB8GA1UdIwQYMBaAFFSW6bSuIQ9gfwWDonycJyDqFeQLMAoGCCqGSM49
        BAMCA0gAMEUCIQC1qvVNBNhVPnoHVyl9k+N0lB3qr3bEogwYh8BFSlo53gIgCWBE
        FyFqIH5bvfu83cYvTtvk5PXouisVcffbQkoNRWI=
        -----END CERTIFICATE-----
        """

    static func certificate(_ pem: Swift.String) throws -> IETF.RFC.`5280`.Certificate {
        try IETF.RFC.`5280`.Certificate(derEncoded: IETF.RFC.`7468`.Message(ascii: pem).contents)
    }

    static func chain() throws -> [IETF.RFC.`5280`.Certificate] {
        [try certificate(leaf), try certificate(intermediate)]
    }

    static func time(year: Int = 2027) throws -> IETF.RFC.`5280`.Time {
        try IETF.RFC.`5280`.Time(
            ISO.`8824`.GeneralizedTime(year: year, month: 1, day: 1, hours: 0, minutes: 0, seconds: 0, fractionalSeconds: 0)
        )
    }
}

extension TLS.Fixture {
    struct Counter: Random.Generator {
        var next: UInt8 = 0

        mutating func fill(_ bytes: inout MutableRawSpan) throws(Random.Error) {
            for index in 0..<bytes.byteCount {
                bytes.storeBytes(of: next, toByteOffset: index, as: UInt8.self)
                next &+= 1
            }
        }
    }
}

extension TLS.Fixture {
    static let rsaRoot = """
        -----BEGIN CERTIFICATE-----
        MIIDKzCCAhOgAwIBAgIUbIjN9Xtn6jl7ZUgp7G3IHyxWuWQwDQYJKoZIhvcNAQEL
        BQAwHDEaMBgGA1UEAwwRVExTIFRlc3QgUlNBIFJvb3QwIBcNMjYxMjE1MTIwMzQz
        WhgPMjEyNjExMjExMjAzNDNaMBwxGjAYBgNVBAMMEVRMUyBUZXN0IFJTQSBSb290
        MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmqFWkcKI7vZn4Fjss7D4
        IXY3NCVSCRRSXPAQTrCyEfgkqpDrs9OQG2SoMbDKeROltXXysufaiZV8xQ5gGCQl
        iMkx+xCUiPVDIteKdcT0hIyKPy/8ywprejRge/jitOa0cSdTyWcCjU1+XwJs54yH
        RjnEnrXk+zpcrLGEgWBfxBzqCcRSY1lcDpLH0S0Z6gV24CloqrFmc12pCcfpeqOt
        njpVgGZPawXx1Riai9qxR8ovtAX4HRdBJKp1jgYyXS0JrGn1QJyL3ADn/T/qE2I0
        VH+Xslt/sm5qo3N8jpifEdTpLASvcGG3SloQC566Heis6KuuAdTFGehGU0g1orFB
        YwIDAQABo2MwYTAdBgNVHQ4EFgQUUqnzgJnOb4ZrYyUKYixOGXX+qYEwHwYDVR0j
        BBgwFoAUUqnzgJnOb4ZrYyUKYixOGXX+qYEwDwYDVR0TAQH/BAUwAwEB/zAOBgNV
        HQ8BAf8EBAMCAQYwDQYJKoZIhvcNAQELBQADggEBADAK6sUppdtARgz7HDI8hYsW
        6rNTjz3rXaoe1zUHSwj2nE/V60pgrQqyXA8k9NqF8iWrI9930nGIZt1cmaT8mByv
        cNgZrrkVWmt2cLhxNkfK7bnj/Q+WCxN+Hm+7RgI8JbJOiT22APZ60J+A/GkMZfES
        OwFoaYHVMT/d0aEzKdBQLwWCBsToSbUv4PmEHIBU81qRRHLdG4F5teTkajafmu9J
        4fKZgEUFxYzPfUt27k7oX2GmLE9A3181l1KNrEzu+gfkazlnGOpedltL9SVIW55j
        gGc7vhzBURWBurTMXwDHH8zBfsNVfeRryWCEFGpbPiZiGq5V/pcHRQp0mYgsIwo=
        -----END CERTIFICATE-----
        """

    static let rsaLeaf = """
        -----BEGIN CERTIFICATE-----
        MIIDUTCCAjmgAwIBAgIUYKfrF+WK5HXJflGos6gfqupHd3UwDQYJKoZIhvcNAQEL
        BQAwHDEaMBgGA1UEAwwRVExTIFRlc3QgUlNBIFJvb3QwIBcNMjYxMjE1MTIwMzQz
        WhgPMjEyNjExMjExMjAzNDNaMBYxFDASBgNVBAMMC3NlcnZlci50ZXN0MIIBIjAN
        BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtbooN1ciSRUjDBHCu7RotU7FX1iJ
        rklwrBxZlk1DhC5/v94huBcBit969kH6/1kEH5ys3Qn9/HBbpG0W6JDKIoWJu0ae
        WObmmefi086cUJVIppsggrip+wzczYD2Fn/QVhYqa7AgWaJdt2IXnX9EPCMNkpif
        b4XaaOb5C35oVFwIHWznNhwEVeNQ/KTH2TzAozmZOQTFAzmEPLDgV4qlPilaZFt+
        +w7T4ynnWbgrd0XjrxRF2rXaNRDKq3MV779m43JsMr8G95iODar3fUsrys5Yhf3G
        ifgZcgcXWbVO+1ckhvpka7zjWkpCPtW+nTHgVXUuGpE1J7pEAVZ9TwPsgwIDAQAB
        o4GOMIGLMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoG
        CCsGAQUFBwMBMBYGA1UdEQQPMA2CC3NlcnZlci50ZXN0MB0GA1UdDgQWBBRl49ZN
        Oz4CON/g7JPLRKRAuYLGYTAfBgNVHSMEGDAWgBRSqfOAmc5vhmtjJQpiLE4Zdf6p
        gTANBgkqhkiG9w0BAQsFAAOCAQEAX5XYDJjqfEHuqGoTwHjTueqyLQHTwVgMYFoN
        +ELwMVrp+LkCE2vShMBSM0LVg27I44tWgrkTfRteV4dtdFrMzChwIn/IWdrCTfTu
        4AjuCL+WSZeQFxCufDatW5KcZDFuvj+05ikc2k7omYLOHKc9SzrwDOkZ1H2GJPOR
        jdA9B/zykeKDm8OeUYlidG0u6IY4WwF10HdB9TZFaAHAqdScjOZHyHnQNnDTXeBI
        2NuWAwKw3VRN4G+ppZchPx3V9vOkgLqCsIs0/EwIIHeCtFHJGKlT4f4o9fCTwBs5
        EyxIuMAFNXIDrdYblmCg9/TGYg+uVNd594v23bbN38rMGdynVw==
        -----END CERTIFICATE-----
        """
}

extension TLS.Fixture {
    static let requestRoot = """
        -----BEGIN CERTIFICATE-----
        MIIBrzCCAVWgAwIBAgIUBuJ0r5flonYV7eHEebhj/rFlIqwwCgYIKoZIzj0EAwIw
        JDEiMCAGA1UEAwwZVExTIFRlc3QgQ2xpZW50IEF1dGggUm9vdDAgFw0yNjEyMTUx
        MjI4MDdaGA8yMTI2MTEyMTEyMjgwN1owJDEiMCAGA1UEAwwZVExTIFRlc3QgQ2xp
        ZW50IEF1dGggUm9vdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABBONIDTxfENa
        KtkeyC2eQ2g71yv/Q4SgwVpxip/YWY5StQGH9KD7BhEJG3+Lbt4x0Obw5Umz91mo
        mWdkiMSaVxejYzBhMB0GA1UdDgQWBBSBZNoWlzTHpFQur7h+svtPy8qtdDAfBgNV
        HSMEGDAWgBSBZNoWlzTHpFQur7h+svtPy8qtdDAPBgNVHRMBAf8EBTADAQH/MA4G
        A1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAgNIADBFAiEAylE8x6kdmwpuVRsVdxfx
        sw+RYnYeMwHa/+wbC/e8/boCIA3IQg6c9CCCaB46uOx3I+1bq8URxk/FNGQ7Vdhf
        +819
        -----END CERTIFICATE-----
        """
}
