import IETF_RFC_5280
import IETF_RFC_7468
import ISO_8824_1
import ISO_8825_1
import Random
import TLS

extension TLS {
    enum Fixture {}
}

extension TLS.Fixture {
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

    static func certificate(_ pem: Swift.String) throws -> IETF.RFC.`5280`.Certificate {
        try IETF.RFC.`5280`.Certificate(derEncoded: IETF.RFC.`7468`.Message(ascii: pem).contents)
    }

    static func chain() throws -> [IETF.RFC.`5280`.Certificate] {
        [try certificate(leaf), try certificate(intermediate)]
    }

    static func now() -> IETF.RFC.`5280`.Time? {
        do {
            return try time()
        } catch {
            return nil
        }
    }

    static func time(year: Int = 2027) throws -> IETF.RFC.`5280`.Time {
        try IETF.RFC.`5280`.Time(
            ISO.`8824`.`1`.GeneralizedTime(year: year, month: 1, day: 1, hours: 0, minutes: 0, seconds: 0, fractionalSeconds: 0)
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
        MIIDCjCCAfKgAwIBAgIURh5wnsGN+4gu8Lo9FdBIvqzd1IYwDQYJKoZIhvcNAQEL
        BQAwHDEaMBgGA1UEAwwRVExTIFRlc3QgUlNBIFJvb3QwIBcNMjYxMjE3MDMxNDM2
        WhgPMjEyNjExMjMwMzE0MzZaMBwxGjAYBgNVBAMMEVRMUyBUZXN0IFJTQSBSb290
        MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAn5tF8BiGL3c3e5zPAx2A
        GRx2SZyuunmXofgoThXPcU0RRuC9qP03B4rDXfLFTwJnrfwhNpZsnxdtC/gSVJJh
        M+gzI/Ow+qclievw/W0HafYO5r4WaDldy0+sjI2kdX1WTWMZrs1AePzLFlg7sGjp
        a/TujMgCQQ/3r90RPdM1T8DNeHl7tA2DVi3H9B+uyFP5fB6+wGuf6zAvJfx6rM06
        1ZbNmyhWmdIznESR0ouhkV+mUgY9ziMbGaJ7TZrKUOQU5L8Kgxx2ylZ8ZQVv/R88
        xJgft5F3Rk4oUfxV1oMaJsiABViB/B5n3uiOhCmp/WIR5Au4ka/4SjzxiJqEzPXI
        qwIDAQABo0IwQDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAdBgNV
        HQ4EFgQU81AIx8gQOWMj+wZdJY94i7y1udAwDQYJKoZIhvcNAQELBQADggEBACu7
        fUo17x+jQMVXS1XAN26M3NiwT34zcagsPSw5n9KxiMXmEs9f52fIW9qIIFz1M1lo
        FAgAaBr174ahZ0x2bwT8M5DsZOnaz2Y7d0q/0j3AToBmYEXwHyTrOd9TBqi4CVtY
        iG6nILGaf5edFWckVifQ8FMSL/Z6lmAxP9oEeB8eBjzaWY/awL6joiEk8gvdVUoS
        ApPWcgA87ub4FWYgRTAQ/JlJMbby26d935j2KDLI4L2RFaE6BnZ69T1FMgk5bKdN
        ZjE13G1gqvgTHsQuYxkHVNTglVh/QRjfe/jWChbuJnrebpJK4OUNMGHqbtKL+rIR
        XRsBg5l3UBzx4ugl/Ss=
        -----END CERTIFICATE-----
        """

    static let rsaLeaf = """
        -----BEGIN CERTIFICATE-----
        MIIDTjCCAjagAwIBAgIRAODXIcsHz0WEKNLfxi9VIr0wDQYJKoZIhvcNAQELBQAw
        HDEaMBgGA1UEAwwRVExTIFRlc3QgUlNBIFJvb3QwIBcNMjYxMjE3MDMxNDM2WhgP
        MjEyNjExMjMwMzE0MzZaMBYxFDASBgNVBAMMC3NlcnZlci50ZXN0MIIBIjANBgkq
        hkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAzTA2zYRp5zbLJpqJjRByQFpsGMsicKB5
        eHoFw2MSlfuzt55Q6yT5CedsiQy1UWYuxxVM2kYFo8Bb//onESeBBVUwgDhzqBw6
        q9+rgZMy0jgxrMA1l/1MJ7KJAprgveH0h+a9ndRL4uO/5k8QwBt0Kb/nJenZJAwX
        /W1R3ecfuJx1LUc69M0sbKgtniXzvHYW2Lk48RadrF8VnbcySPd7gL5sG7SaLaoE
        I+mytJTZSAgl9M1Mc9wbjakjRORXfIrmpl9f41P7M1+XFHzzH+1G5YYWBVs3+wqg
        UHxH8LG4p4TJYWlRpQR2GSvysA96RN+OzEgXJtDmVLFFiUv41ra4JwIDAQABo4GO
        MIGLMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsG
        AQUFBwMBMB0GA1UdDgQWBBQAM9ZzzVoW75Hlz3+X2oZ+763XhzAfBgNVHSMEGDAW
        gBTzUAjHyBA5YyP7Bl0lj3iLvLW50DAWBgNVHREEDzANggtzZXJ2ZXIudGVzdDAN
        BgkqhkiG9w0BAQsFAAOCAQEAiUi/nRuovM2XohrdFiWBGJ8WttHaWSSp8qUU9D5y
        UXt3SxGKN21Evu6Tjr7PA59pxOd7o09jMUx+ydY8/6JiiJjxLe1ceaULdReqt2Z2
        Rb2JK8DdJGDISJw1/NjhdbggbvgnarVxJjnLQIztvqY2htM662aDU5FtsDQvg/Wm
        q1i1QnVQQsbBKeAnY7AaKUw0pfUczISXDE4qphgPezYwiUWT8fpy2w+0j7yElDay
        ZhIq+rs5HB9CcS0XV4/YyOT43FQ3+WaCqSj2QIGzFeF/YkBV8SD54Aaz2P3/lzUa
        0wRfKbvhOqN3gM1jrBC/0ADXUlLOV2MKft5rjSE0M2QvAQ==
        -----END CERTIFICATE-----
        """
}

extension TLS.Fixture {
    static let requestRoot = """
        -----BEGIN CERTIFICATE-----
        MIIBhzCCASygAwIBAgIUfVukQiqUKfBLuzrYps7ikzNdlKgwCgYIKoZIzj0EAwIw
        IDEeMBwGA1UEAwwVVExTIFRlc3QgUmVxdWVzdCBSb290MCAXDTI2MTIxNzAzMTQz
        N1oYDzIxMjYxMTIzMDMxNDM3WjAgMR4wHAYDVQQDDBVUTFMgVGVzdCBSZXF1ZXN0
        IFJvb3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAS8b/jZZenR8DHAd+3aModz
        GSJnwCPzFseIzMOkcifAugferBfCOMIFA76r7I1KwSp/T+BFwuxI5RZoPOmGT0q3
        o0IwQDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQU
        /g6qjrHm/gK26RwPhXaZ6z6847UwCgYIKoZIzj0EAwIDSQAwRgIhAMQ4fRzhH2RU
        m4vC+DMI05i1F7zuf/pL/IdriZAT+fPtAiEA8t4/rsQGEeITKX6Tgw1kTm3JlZu/
        i+ripVhizyuAUL4=
        -----END CERTIFICATE-----
        """
}

extension TLS.Fixture {
    static let p384Root = """
        -----BEGIN CERTIFICATE-----
        MIIBvzCCAUWgAwIBAgIULd8eFb56/P+oTaAOpUNuRMpXEdEwCgYIKoZIzj0EAwMw
        HjEcMBoGA1UEAwwTVExTIFRlc3QgUC0zODQgUm9vdDAgFw0yNjEyMTcwMzE0Mzda
        GA8yMTI2MTEyMzAzMTQzN1owHjEcMBoGA1UEAwwTVExTIFRlc3QgUC0zODQgUm9v
        dDB2MBAGByqGSM49AgEGBSuBBAAiA2IABBTJd8CMHxUG+Px9RVg9qr+G1VjDRIsh
        kd0i8lqydXD2NsdSDIjE24JMyUZZONpjwYIwjBy7Ya/WfKy+l4qQisJ0F2Ry3qvk
        wys7ikctg29DGBEYkcwfbTOCuO4C/ieULaNCMEAwDwYDVR0TAQH/BAUwAwEB/zAO
        BgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFCTBzzhPAniNg6/+fmSLxf68T6v8MAoG
        CCqGSM49BAMDA2gAMGUCMFFJ/FUOiLyB8sgIZqdE7U1FS9EUqQcZAVeXYyPe6XpJ
        tc5eHqtCwAJF3JAwEyqtvQIxAMe87Qr7Ol1ui85EmBkYk576dur+8nzhJ5IZV2ev
        6Osx69p8KpdBDeO8Tf0kooB9KQ==
        -----END CERTIFICATE-----
        """

    static let p384Intermediate = """
        -----BEGIN CERTIFICATE-----
        MIIB6DCCAW6gAwIBAgIRAKo9HUI2iHSL7XyZQjuXPWAwCgYIKoZIzj0EAwMwHjEc
        MBoGA1UEAwwTVExTIFRlc3QgUC0zODQgUm9vdDAgFw0yNjEyMTcwMzE0MzdaGA8y
        MTI2MTEyMzAzMTQzN1owJjEkMCIGA1UEAwwbVExTIFRlc3QgUC0zODQgSW50ZXJt
        ZWRpYXRlMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEL8gENX3KcSzr+PPuMHzrazar
        WTvyOwIEU1NZZYTLqH97zcjkxV6Ta5glMRoKTVWwavONwsjiEZNW5xbD7nS8OoIA
        Zq0i2OOG8ibmrh7yvO6igOWNcef5lJYSlt3mM5JYo2YwZDASBgNVHRMBAf8ECDAG
        AQH/AgEAMA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQUotEQzlDf8bOWbckIfPhs
        Rohy5kkwHwYDVR0jBBgwFoAUJMHPOE8CeI2Dr/5+ZIvF/rxPq/wwCgYIKoZIzj0E
        AwMDaAAwZQIxAOzDOEJf/ZHhwT4lKZ3vlzoMqGqqsbJ3qpntZmxWK5oVD+0VS5rR
        b5gcxDpCFga2lAIwBrLkcNBuSOw4AFHLpmE83120gi6chzpes51k+tBPBJohjRDu
        L+QWfe/jFDYE+DK2
        -----END CERTIFICATE-----
        """

    static let p384Leaf = """
        -----BEGIN CERTIFICATE-----
        MIICCjCCAY+gAwIBAgIRANoOPNjhyymV3lOsl5GYQ4EwCgYIKoZIzj0EAwMwJjEk
        MCIGA1UEAwwbVExTIFRlc3QgUC0zODQgSW50ZXJtZWRpYXRlMCAXDTI2MTIxNzAz
        MTQzN1oYDzIxMjYxMTIzMDMxNDM3WjAWMRQwEgYDVQQDDAtzZXJ2ZXIudGVzdDB2
        MBAGByqGSM49AgEGBSuBBAAiA2IABMUtxa5S6ZXxODWqR2Zk+UtUWUp6OoEIZaEH
        MoA36FfV1dP+z6W44z1TN4Ycbk/QOPbxZ7TmbvXK7y1FEyoY1GNKfskCRq62YmE+
        me+nQ2aDAkCsbsR/kKhTMgIVfDkJxKOBjjCBizAMBgNVHRMBAf8EAjAAMA4GA1Ud
        DwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAdBgNVHQ4EFgQUu/FXv4Ha
        ux7O8qg9Kb7OAc471cIwHwYDVR0jBBgwFoAUotEQzlDf8bOWbckIfPhsRohy5kkw
        FgYDVR0RBA8wDYILc2VydmVyLnRlc3QwCgYIKoZIzj0EAwMDaQAwZgIxAIkRe/zT
        wDviQmmjCMU91q6Oi8Qdfc3OWHy7SrtiF3R8o2MnEIJgkdBLvJgZeEK4bQIxAOG1
        5sMA9oOERBRkRAApXEf73tm821wDOzhEfHJWnYcQtq0YjG1w/E+dfsQotc4A3g==
        -----END CERTIFICATE-----
        """

    static let sha512Root = """
        -----BEGIN CERTIFICATE-----
        MIIDEjCCAfqgAwIBAgIUfusLxHxLnAcdWuIuLpGcc7rmJGowDQYJKoZIhvcNAQEN
        BQAwIDEeMBwGA1UEAwwVVExTIFRlc3QgU0hBLTUxMiBSb290MCAXDTI2MTIxNzAz
        MTQzN1oYDzIxMjYxMTIzMDMxNDM3WjAgMR4wHAYDVQQDDBVUTFMgVGVzdCBTSEEt
        NTEyIFJvb3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC5kkQ7JmAg
        u44tSh+5un+y8WTQv+PwaaDFbRhT2XHluNWNsYftUMb+FWI1tND7lrrKVCKs+smw
        aeu4oiy1jts7clN1VqwtnFu/m0TUQSuw+njl4BXiUl8UoxoKbOFNHVuCkiUhCo95
        amBiTVkz9M2no0kkhx4xzJ5iNVAN136QYMiE/7VLx1Z9aqSWReYsVp0Ty3fYw0di
        YnHBsmA2aKvmc9FnmU1fCrIt4d9AcsEESuEl+oXJxuGYctDx85xPVS3mrStHyCX/
        2ckuSmxaaQ58p85QI3V/fZzQMDoiVh/KDsrMbVCGRj9ANu1rprBXRJnHbSD958Kk
        5CL2itg8N2bhAgMBAAGjQjBAMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQD
        AgEGMB0GA1UdDgQWBBTTsHUKvq9hAfIFrvXY/Y5mwlO57jANBgkqhkiG9w0BAQ0F
        AAOCAQEAPd0HIUoBOKey8dKgTkZ248UQXZdOFo/ipmsZxqyDZGnPR6/Hsjwg5qq/
        hkgm6Fe6lT8GXKks1yRiXIN2uGVpoG5uCquNo1+F6lue44s14BMmDy08sLdS2mBU
        JA5/2WXV9NTm9qRARrKuVjMhgrrGXKYjMrfaksXyi5XM1X0YLc9BUeC0UEuU7cyS
        lqnNQEc1eQEjkKZbeDntu2I4fps5oENWCoxRtSkBYh+jC4W5cftTvDeGvwsKFJgw
        cD87zlcctJl5IhqIEKCq1PmplJmXlilR+MCncfcXmuvQQTH4rWyoFgLE3scHKpAh
        H6F/63QrkbcNAZNY1VI3+Mpwk2QbJg==
        -----END CERTIFICATE-----
        """

    static let sha512Leaf = """
        -----BEGIN CERTIFICATE-----
        MIIDUjCCAjqgAwIBAgIRALyXhzMbxbl69ppkY+Z8F08wDQYJKoZIhvcNAQENBQAw
        IDEeMBwGA1UEAwwVVExTIFRlc3QgU0hBLTUxMiBSb290MCAXDTI2MTIxNzAzMTQz
        N1oYDzIxMjYxMTIzMDMxNDM3WjAWMRQwEgYDVQQDDAtzZXJ2ZXIudGVzdDCCASIw
        DQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANwkLw+Kn/a1GsjbUSTBh1zI3BPA
        rZbQM9k3JAyp5baVc1tGiXW0zjmrqkQODLESpAYB5tC70X/5a/FQ8igxFvQeHSHB
        TTmYsL35hCIM6/T5Gfcr9iR2i7+b1Ljr54/AzdiS7zEDo4En7mCnf0TvFxIgEY4r
        H0xMdkuRMpWu7G0Wekmutoo0S1Z1LX+XOXqO+l4vsa8RUa/zIqLIhUirXVZCjGXC
        sQQBBoS11jOWE0v5kLi5c3CaZ3h/5D9+pDtsypbXWFz3OQCc4MdtdUBDnXInTsx5
        vIwhp8Ba4lwNjddLH3IFasAO40QR2kD9INqW/sthI4yIsj4VBo3+3jEUEcECAwEA
        AaOBjjCBizAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAK
        BggrBgEFBQcDATAdBgNVHQ4EFgQUp9aX9GgXUisspsrur6vnl0a0dWQwHwYDVR0j
        BBgwFoAU07B1Cr6vYQHyBa712P2OZsJTue4wFgYDVR0RBA8wDYILc2VydmVyLnRl
        c3QwDQYJKoZIhvcNAQENBQADggEBAJoCX3Jw9k0SBm7lFGyVBEHAn/0eTeepp3fM
        cBFMxn4zYyHH5cNZ5+44E1X9R0bJOh7s4Xt4XHPe1KIh/DyeCNv4qveRb4mlEX6Q
        JqbTltqy9U7jxjEyvDciEa1sc0qaLxDnvF4KE4iW64F6cJt8aTMHJLZ2qx9GQ7Cw
        Gw8m3w/mPqK+67eLVent8Gtg23QdBrXiBuJf7G30aR1JA0rHKE3bVGE/xkwq/x1i
        8l/jGinywf89Nzl1I4RbLw6q7faKQqnw+5Py5hC+XhbG4CVQvjf4aU22ll2ySv6y
        AcaXAF0A5OmJYRSoAWk9mKDAQKcMNg6cI2mtpwPeVLuK91LsMms=
        -----END CERTIFICATE-----
        """
}

extension TLS.Fixture {
    static let authenticationRoot = """
        -----BEGIN CERTIFICATE-----
        MIIBjjCCATSgAwIBAgIUO4RS9FerQxKRiIbB5io8mjlg9cIwCgYIKoZIzj0EAwIw
        JDEiMCAGA1UEAwwZVExTIFRlc3QgQ2xpZW50IEF1dGggUm9vdDAgFw0yNjEyMTcw
        MzE0MzdaGA8yMTI2MTEyMzAzMTQzN1owJDEiMCAGA1UEAwwZVExTIFRlc3QgQ2xp
        ZW50IEF1dGggUm9vdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABGGtSQIDw5V0
        ZMZPoe71Sy1mxF20RJWIUAWP+JXiZuYKRs1nTCBhiOZQpwZXH+FKEVGoPkklVHAH
        yQzx/IujbbmjQjBAMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMB0G
        A1UdDgQWBBTXANdTpYvQw5oF+Kp86C9Pks4DLzAKBggqhkjOPQQDAgNIADBFAiBs
        2stKn8YzYYoOXuZNhsbaLLlY9VkUJV2BRkzDsYdpigIhANYIsdVO8fA/7b114wYN
        zkiG+xAzwujG/gNg9D2Jnw8X
        -----END CERTIFICATE-----
        """

    static let clientCertificate = """
        -----BEGIN CERTIFICATE-----
        MIIBtDCCAVmgAwIBAgIQBdtOG47nwAwooSC0mszvzDAKBggqhkjOPQQDAjAkMSIw
        IAYDVQQDDBlUTFMgVGVzdCBDbGllbnQgQXV0aCBSb290MCAXDTI2MTIxNzAzMTQz
        N1oYDzIxMjYxMTIzMDMxNDM3WjAaMRgwFgYDVQQDDA9UTFMgVGVzdCBDbGllbnQw
        WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASS6KDd2xQg1RsomwLrt38RA+YUca3n
        PSEs5nv/4cczpg0T5P9t9bxr2PVaCBBqCcVhHKCi+TkkOcA8cy55bwiLo3UwczAM
        BgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcD
        AjAdBgNVHQ4EFgQU+ARbH9RFtrmcHmB6gXwUivmbp48wHwYDVR0jBBgwFoAU1wDX
        U6WL0MOaBfiqfOgvT5LOAy8wCgYIKoZIzj0EAwIDSQAwRgIhAK7u1EMLVZ/6x3QV
        of/SjhF9tm485TfIlMAOpb83bi7hAiEAgL1xANiYbfeXmt2ITcZtSSNbucYjxB6p
        id7CJWoa8rI=
        -----END CERTIFICATE-----
        """

    static let ecdsaSHA512Root = """
        -----BEGIN CERTIFICATE-----
        MIIBkjCCATmgAwIBAgIUbuhvSMKz8LmLV7JIEqPeob0bmlowCgYIKoZIzj0EAwQw
        FzEVMBMGA1UEAwwMU0hBLTUxMiBSb290MB4XDTI2MTIyMjE5MTYwOFoXDTM2MTIx
        OTE5MTYwOFowFzEVMBMGA1UEAwwMU0hBLTUxMiBSb290MFkwEwYHKoZIzj0CAQYI
        KoZIzj0DAQcDQgAEBsHRtfPoRVt0DFcDfwIKy+4+SKsFITk5g4jsaaLI9Ua0Xky4
        RUKqQyJeJDi+rxHm8XPepS44QBwcKw9d3ECYaqNjMGEwHQYDVR0OBBYEFK39vKnt
        m8sFrTW6Xot7RwWptzNRMB8GA1UdIwQYMBaAFK39vKntm8sFrTW6Xot7RwWptzNR
        MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgIEMAoGCCqGSM49BAMEA0cA
        MEQCIG9BGTDUBhwezs/6IYDawiWeaireOW3slakGleh6jAwdAiA1B+nG1U0EeZ8X
        a7bixHSLVNsPN+outJe0LMjWpm8NyQ==
        -----END CERTIFICATE-----
        """

    static let ecdsaSHA512Leaf = """
        -----BEGIN CERTIFICATE-----
        MIIBrTCCAVKgAwIBAgIUIf/Z8M0hEyFui/HAQZEJ3Kvji+IwCgYIKoZIzj0EAwQw
        FzEVMBMGA1UEAwwMU0hBLTUxMiBSb290MB4XDTI2MTIyMjE5MTYwOFoXDTM2MTIx
        OTE5MTYwOFowFjEUMBIGA1UEAwwLc2VydmVyLnRlc3QwWTATBgcqhkjOPQIBBggq
        hkjOPQMBBwNCAARO1bF9XF0ej9FRoewe0B6O3l39/uZwLoB7f4/QYbImD0M9M3nR
        9dNBjjYn/MhuixhoArGazUII8jgHcDqeWgtao30wezAWBgNVHREEDzANggtzZXJ2
        ZXIudGVzdDAMBgNVHRMBAf8EAjAAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMB8GA1Ud
        IwQYMBaAFK39vKntm8sFrTW6Xot7RwWptzNRMB0GA1UdDgQWBBRfDJGY1Xwg9iim
        vEWBvl4EOIvK3DAKBggqhkjOPQQDBANJADBGAiEAmFr3VYFFRJcbKhS9lQIDtYUD
        kyf1kyRsUS+JNNqsw74CIQDK4t02vzyd6NL0QG5Qwx3VI+XeZKC8iizRX0fW9508
        Ow==
        -----END CERTIFICATE-----
        """

    static let unnamedCurveKey = """
        -----BEGIN EC PRIVATE KEY-----
        MCUCAQEEIBcUjwp+RnMaVm4G6AhkhHoh2DRTdVuH+jkaKKK3jUez
        -----END EC PRIVATE KEY-----
        """

    static let clientKey = """
        -----BEGIN PRIVATE KEY-----
        MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFxSPCn5GcxpWbgbo
        CGSEeiHYNFN1W4f6ORoooreNR7OhRANCAASS6KDd2xQg1RsomwLrt38RA+YUca3n
        PSEs5nv/4cczpg0T5P9t9bxr2PVaCBBqCcVhHKCi+TkkOcA8cy55bwiL
        -----END PRIVATE KEY-----
        """

    static let rsaKey = """
        -----BEGIN PRIVATE KEY-----
        MIICdgIBADANBgkqhkiG9w0BAQEFAASCAmAwggJcAgEAAoGBALvJKEO69GWhfsGx
        zK045CpdWTzCZikfG0BtUAh4oGgepqRVHy2H6gEV+YayQHdoqFoph3lYmvEJ2L16
        PJ6WiisVBqFrhuxx1nKaHGxNlyxsn+roKoq5uY0pouQGmaV43IvgrWFc7PUwDpSd
        KwaiWo7VSnpCv6GphXTsvSubWbBrAgMBAAECgYBqf7sGLpFM0jpBP8UEuK8uF6L0
        govN5oZeE6DALSlL45Y+vMfh2qMr2nqZmZ5WGlTgTY03lLjK2vrA+wJGLrpMm8/3
        TuDpRCkw8yEgH41h6aRdNv2Ry2twruloC1kKfFA9tPHCoGqeSNQM2h9CMgw+6wmR
        qMy0PqD3zLgL2wmxAQJBAOO4kYOl8oeGj/K5lL49SHsrO/Q3WFJAsqGOCLav2itP
        1P8AYJdEJsqW3IQlJ+KwtxpmBxw0VDN4KZDV17dmruMCQQDTGwRXrXSlTvfywA0A
        4G/2Qu9X1Eecf5pSkFh4IS+M15U772cilDUUyJGKHgef75gX2D13OTjirO7qST0O
        q2bZAkApCFvoDeHqu7t6cCg2M1K5JuwxsDtQ7umBJNe7G2rDfSoTHN1KxHP88zwe
        75cFSPRlZFcJpQA7Gf7bYzzwhicjAkEAnZvBHTiaKsUPZwQtcScfUAtfKAKLyHKY
        I+YyttWH664Uc9/j7zQZgT/RMP4EkUrPEZZXJYjqSIn2AaLWW/pp2QJACNSK7skm
        EWy1usx/va6RT/HJgBGmdxWKhWu7rbkMUEPiS8us0R+VEaV1b6xI+dUjhPi/24KK
        tNHlhPjeaSM/Vg==
        -----END PRIVATE KEY-----
        """
}

extension TLS.Fixture {
    static let leafKey = """
        -----BEGIN PRIVATE KEY-----
        MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgfE81ICK82f0yIV1O
        bPiEwSkVcFAGU9Fmop4+GYD25BKhRANCAASnkDQj9Nc85vBW5Xi6DJNKa7YVAP6Q
        OuhzVO+oO4s8H6wVEkJnS4tfemQ+SO7i2PRjfTSMn0OMlRKse8daDZ49
        -----END PRIVATE KEY-----
        """

    static let rsaLeafKey = """
        -----BEGIN PRIVATE KEY-----
        MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDNMDbNhGnnNssm
        momNEHJAWmwYyyJwoHl4egXDYxKV+7O3nlDrJPkJ52yJDLVRZi7HFUzaRgWjwFv/
        +icRJ4EFVTCAOHOoHDqr36uBkzLSODGswDWX/UwnsokCmuC94fSH5r2d1Evi47/m
        TxDAG3Qpv+cl6dkkDBf9bVHd5x+4nHUtRzr0zSxsqC2eJfO8dhbYuTjxFp2sXxWd
        tzJI93uAvmwbtJotqgQj6bK0lNlICCX0zUxz3BuNqSNE5Fd8iuamX1/jU/szX5cU
        fPMf7UblhhYFWzf7CqBQfEfwsbinhMlhaVGlBHYZK/KwD3pE347MSBcm0OZUsUWJ
        S/jWtrgnAgMBAAECggEAExX5AwTeFPOz0dNuGAD/n5zJkUTT30YOBnbTMml0wR64
        iMvhGv5Fa/Zq0hSsiPXIRBxnGaaJv8GUzSqnl6DlD2ntKQAXQfveOT6E5XibsZIo
        jLkUQx78hnTE6ckePotWA44i9RtaM7CbmQChvjzPgVKoXY5y9Ddrw9b3Vny5JqK8
        Xi5RMEHPkoG1Sa4brlIoACVUCmZ9FKv6JYb5yJSd9wKheJ5K2fm2FuanKX0um0ct
        TEoTqqpS3WVVQM9BSH2KBVMY0Zmfm9QxmCF/nsfOkIQy4fIbCn3Cs7vGxf6MIGui
        ejZG5CZcfiXKgb3OsMU4L2vmjpZCXFyQ1jEff555AQKBgQDpzaUwbFaG6huqTo4i
        3JRyRAFi6/5HQznIpTPam5VQlxcGH1NscGvUraMuWvSt4GF5SUptxv/buhCFxjY0
        s2HN/+uPppoTJhjBPjX+/8a/aLQMUXhXiW9nHZnkRinHhPQ31Ezf7HBmgNnBkZSh
        MimFLqQnu3TfAhOJcbvDahJ/mQKBgQDgqxxbOQ0psjN+IRaVOVZKcpAEZLykjmSC
        qS4JwO+qwqhi02cUh/hNrCpgu4sADAcR+9TYbcjeExV6+BuR/6KbjbZpPJ+mpaRW
        /85a6sHadKQ0coA7S5wDYft7G9yDp/M38Nvk2kofiBljMknHqbpdaQ8w06PiQd0D
        MweSHhzNvwKBgBn6gapZv1uKU7yesehpvgzcRZMqSby9WYRT5ukZdIPZ5fMGNAzO
        iQy+pm0WKi3PysThQeXkwLU3fXJ/zbIZZHqxPwldJ62NBB8kvHczEHBgP/FGdCq1
        2K0KevkEWswSl9hEPK585RhepNN/S5aFrltgDVlk2N2Wq3kQLB7QgHGxAoGAJJaZ
        Qp3y79RuoF7hH6I71Fn97Ek/k4kBA2pr7fi2z1duNtH42pYeMQAV0rUYOQS8bghW
        LH0MlmYDPIiFbOx13eFhUJgn4+rb7bMxNws+UMZoK4ZuLbntiXt+ihkKe4JxkK2w
        EgAezC3M/KOm8lZI3IeMisYczW8ugCPiWsB+rl8CgYEAg9PLHEhnC4NaI8dwvFlX
        13SIvpuBzLdGgrsFZAQxtaueBKjccwr6GFaoNgdzqgjADA8s1Z+LhhXJEwnCxedP
        gRHlAjIS96//TrB1B0WuCUyL9pq0XWx0lCYj13a4urh9pF+GM4U5VStCMOSivOYC
        /6XDf4XeoYBu6AHB7DI+m7E=
        -----END PRIVATE KEY-----
        """

    static let requestLeaf = """
        -----BEGIN CERTIFICATE-----
        MIIBxTCCAWugAwIBAgIQaFPSYT24HWHfXw4S6yTgrzAKBggqhkjOPQQDAjAgMR4w
        HAYDVQQDDBVUTFMgVGVzdCBSZXF1ZXN0IFJvb3QwIBcNMjYxMjE3MDMxNDM3WhgP
        MjEyNjExMjMwMzE0MzdaMBYxFDASBgNVBAMMC3NlcnZlci50ZXN0MFkwEwYHKoZI
        zj0CAQYIKoZIzj0DAQcDQgAErxVnomuPLIAzOpO1n8I5AKrZ6nmBh6lu48p8HsC3
        yEKZS32iQTXT6DA7Pgcv/1cT+mfky4Sqz0tmyZHzx9ALb6OBjjCBizAMBgNVHRMB
        Af8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAdBgNV
        HQ4EFgQUyGoGlcXmhI2ozQTrCRCCI6dow2IwHwYDVR0jBBgwFoAU/g6qjrHm/gK2
        6RwPhXaZ6z6847UwFgYDVR0RBA8wDYILc2VydmVyLnRlc3QwCgYIKoZIzj0EAwID
        SAAwRQIgDFwbdajrpbsP7M4q2AwMIK1LUXsWEpXIGWecZmXiShQCIQCu08T/AQPc
        8aGv42LMRm+RAn6F4NVbwH6UkRqoS7K5sg==
        -----END CERTIFICATE-----
        """

    static let requestLeafKey = """
        -----BEGIN PRIVATE KEY-----
        MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg5OjJDgr+xa71rtsc
        QRR0xoEUFJbOe5nII1UKJeXyp8uhRANCAASvFWeia48sgDM6k7WfwjkAqtnqeYGH
        qW7jynwewLfIQplLfaJBNdPoMDs+By//VxP6Z+TLhKrPS2bJkfPH0Atv
        -----END PRIVATE KEY-----
        """

    static let p384LeafKey = """
        -----BEGIN PRIVATE KEY-----
        MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDCC2SrFi/GbEl/FFHL7
        mIAykx6WMpttHyTe+FKCKSN/WBYeg4WAEh7oiZzZb2+QZzShZANiAATFLcWuUumV
        8Tg1qkdmZPlLVFlKejqBCGWhBzKAN+hX1dXT/s+luOM9UzeGHG5P0Dj28We05m71
        yu8tRRMqGNRjSn7JAkautmJhPpnvp0NmgwJArG7Ef5CoUzICFXw5CcQ=
        -----END PRIVATE KEY-----
        """

    static let sha512LeafKey = """
        -----BEGIN PRIVATE KEY-----
        MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDcJC8Pip/2tRrI
        21EkwYdcyNwTwK2W0DPZNyQMqeW2lXNbRol1tM45q6pEDgyxEqQGAebQu9F/+Wvx
        UPIoMRb0Hh0hwU05mLC9+YQiDOv0+Rn3K/Ykdou/m9S46+ePwM3Yku8xA6OBJ+5g
        p39E7xcSIBGOKx9MTHZLkTKVruxtFnpJrraKNEtWdS1/lzl6jvpeL7GvEVGv8yKi
        yIVIq11WQoxlwrEEAQaEtdYzlhNL+ZC4uXNwmmd4f+Q/fqQ7bMqW11hc9zkAnODH
        bXVAQ51yJ07MebyMIafAWuJcDY3XSx9yBWrADuNEEdpA/SDalv7LYSOMiLI+FQaN
        /t4xFBHBAgMBAAECggEAAoKpsd4InWMdLibD1DGwgES6ZlQfYhNlUIpQ75F2bILR
        pZd2Zx5LylJtndqhu7SipFoJ6gJ0lhRf29Ihj6uhWryZdk3d8TlGLY62g4gI5/PC
        aIsauYvd9fd8deKJF4xciAGnzjPtfcI0dTS2EJ6tqCx4u1mqrqHY38kFByfPJx5v
        lMXCx96JWqr1rfQKAeEIiGmIGCUKnaI6+93HJEhV7gAispK/djjV04YWc5hVbUMl
        hj7qQWtSLBQ+upvZNunIntOVue9RdpgOG+Xepq3EL7m/y1Tkr+OzcdlRVS4mKPwp
        mhgYtHsMjxcDhOeAFYkpph0yWH6Nu/uE9Nld9/sMWQKBgQD49mXiXvxTVvy6YD2h
        TmcLUUDYSpJesMUYDQrL3dR9iSnSrrdkS1LFft2Cbqt7vI4GMzGWb16pk2roDr7c
        J2LrjOujzg2dYXIgKlp8Cq83Mq8df2w0a72Pk0/Vvkqg0LI9ZtRHX9mLPWmWyhVd
        RRw3wvho2k8W+iO04ZC086qj5QKBgQDiXTktD/nRqUmZMt+Qz7rEWXf8RXMRGtTd
        /0BzGjpPO1kH3XOqJboaohjt00ddMpdJvrTubur+RxnxvnxDhfuYaclDDF1r5FRT
        dQdVs/scHXtwnmpUTlqutJMlmRHpYhd+ylW8idA7YFQ6+lxaocA/+iYR7fve9CRH
        1XkpDCEQrQKBgDaQ6qu+3db2TdYbmeZs5LDaUjgVwBb473niAefE6vnIwl3m5VMa
        Hz4iHDKmRveL0CUTu16ZckoAgYHzGWnvSAMQk+UHGHzSCs15+vMM9HJIrZDtiK3E
        n3uEcg8K8hhlJWvHyecK3wdhom7mQ+B5cUHXfdKdZpBGquTOO4UtkszxAoGBAMXK
        DxuAyhiYguaJvS8bU2Ydhum3BUP83eLcFcR9NlXk1XY52cbiECsVWBL2eXTFr8uQ
        BygPYuWr2s+QUaPuflg+ls0vELIlYElMCIyqJs/6MtHEmcPwcuwUfD5t8WirfTwc
        L639/STklrSx7eCDVSiRupIQD/RP/yOFM8jaAEpBAoGAEIBM63brSvqsjHs7EH80
        KMsTQ4GAojUswzkpkZ8LO3UoFPDkJhOy++XYblMN7AxUycD4EGtuQ1z5Ov0AIHBm
        fKBxCRpSNMXVrKwOKLLZXrReE795g2CoMqCaCZAShpwZHX3PvNLkEqWZvE8ghv0C
        75OTwu4QwTyFwfYiJ/z4j+Y=
        -----END PRIVATE KEY-----
        """

    static let authenticationLeaf = """
        -----BEGIN CERTIFICATE-----
        MIIByjCCAXCgAwIBAgIRAIMKqNN9BsJfWLlti1Qa5rswCgYIKoZIzj0EAwIwJDEi
        MCAGA1UEAwwZVExTIFRlc3QgQ2xpZW50IEF1dGggUm9vdDAgFw0yNjEyMTcwMzE0
        MzdaGA8yMTI2MTEyMzAzMTQzN1owFjEUMBIGA1UEAwwLc2VydmVyLnRlc3QwWTAT
        BgcqhkjOPQIBBggqhkjOPQMBBwNCAAQee15HMVqHZml0SVIlHz6MkjpPzI9ybg2H
        nHyxe4xjlQ6aLnf1Y+p8phjAsp6TDSFIzK2T6DLKHvmkOHVoFBXGo4GOMIGLMAwG
        A1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMB
        MB0GA1UdDgQWBBSyBYtzUVmva02qQMWbkPTlkjHt3DAfBgNVHSMEGDAWgBTXANdT
        pYvQw5oF+Kp86C9Pks4DLzAWBgNVHREEDzANggtzZXJ2ZXIudGVzdDAKBggqhkjO
        PQQDAgNIADBFAiBe86yDgr0kJBM/XkgWib18y6Sdt7plAfTkpE3Zi29oSAIhAIxc
        2D8Ox00M75vneGhYYhreh8GYJofzZMoEYiNQWAmP
        -----END CERTIFICATE-----
        """

    static let authenticationLeafKey = """
        -----BEGIN PRIVATE KEY-----
        MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgHZHNOqacVBkf9wn+
        RqI8qfDHO5F2Jn2dkrJuQdtVkI2hRANCAAQee15HMVqHZml0SVIlHz6MkjpPzI9y
        bg2HnHyxe4xjlQ6aLnf1Y+p8phjAsp6TDSFIzK2T6DLKHvmkOHVoFBXG
        -----END PRIVATE KEY-----
        """
}

extension TLS.Fixture {
    static let reissuedLeaf = """
        -----BEGIN CERTIFICATE-----
        MIIBiDCCAS6gAwIBAgIBBzAKBggqhkjOPQQDAjAWMRQwEgYDVQQDDAtzZXJ2ZXIu
        dGVzdDAgFw0yNjEyMjMyMjA0NTZaGA8yMTI2MTEyOTIyMDQ1NlowFjEUMBIGA1UE
        AwwLc2VydmVyLnRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASnkDQj9Nc8
        5vBW5Xi6DJNKa7YVAP6QOuhzVO+oO4s8H6wVEkJnS4tfemQ+SO7i2PRjfTSMn0OM
        lRKse8daDZ49o2swaTAdBgNVHQ4EFgQU7Hnoa/qu1dyoaJWUNxabfmbFRPowHwYD
        VR0jBBgwFoAU7Hnoa/qu1dyoaJWUNxabfmbFRPowDwYDVR0TAQH/BAUwAwEB/zAW
        BgNVHREEDzANggtzZXJ2ZXIudGVzdDAKBggqhkjOPQQDAgNIADBFAiEAiSeaxwlY
        79rd3WQjzdlpAcpLnaO9/5QfMj7+s5Bx45sCIAGy5emjeG5MMPLiOp3unDIdXAoE
        Y0fU+CetLJWCI9Mh
        -----END CERTIFICATE-----
        """
}
