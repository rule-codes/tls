import Foundation
import IETF_RFC_5280
import ISO_8824_1
import ISO_8825_1
import TLS

extension TLS.Fixture {
    static let pssRoot = """
        -----BEGIN CERTIFICATE-----
        MIIDgzCCAjegAwIBAgIUL0Z/j/w5w+/c3r6TRvq7GmL7lWIwQQYJKoZIhvcNAQEK
        MDSgDzANBglghkgBZQMEAgEFAKEcMBoGCSqGSIb3DQEBCDANBglghkgBZQMEAgEF
        AKIDAgEgMBwxGjAYBgNVBAMMEVRMUyBUZXN0IFBTUyBSb290MCAXDTI2MTIyNzE3
        MTYzNVoYDzIxMjYxMjAzMTcxNjM1WjAcMRowGAYDVQQDDBFUTFMgVGVzdCBQU1Mg
        Um9vdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAM0wNs2Eaec2yyaa
        iY0QckBabBjLInCgeXh6BcNjEpX7s7eeUOsk+QnnbIkMtVFmLscVTNpGBaPAW//6
        JxEngQVVMIA4c6gcOqvfq4GTMtI4MazANZf9TCeyiQKa4L3h9IfmvZ3US+Ljv+ZP
        EMAbdCm/5yXp2SQMF/1tUd3nH7icdS1HOvTNLGyoLZ4l87x2Fti5OPEWnaxfFZ23
        Mkj3e4C+bBu0mi2qBCPpsrSU2UgIJfTNTHPcG42pI0TkV3yK5qZfX+NT+zNflxR8
        8x/tRuWGFgVbN/sKoFB8R/CxuKeEyWFpUaUEdhkr8rAPekTfjsxIFybQ5lSxRYlL
        +Na2uCcCAwEAAaNTMFEwHQYDVR0OBBYEFAAz1nPNWhbvkeXPf5fahn7vrdeHMB8G
        A1UdIwQYMBaAFAAz1nPNWhbvkeXPf5fahn7vrdeHMA8GA1UdEwEB/wQFMAMBAf8w
        QQYJKoZIhvcNAQEKMDSgDzANBglghkgBZQMEAgEFAKEcMBoGCSqGSIb3DQEBCDAN
        BglghkgBZQMEAgEFAKIDAgEgA4IBAQCaUwjQ2kBXaAnMzRzAoEXzHsBd9+69x5US
        B6IbzxFj5aJmmAbwJ4zvlu7tOG0ZEFNQHBZItP+BuFjWclkLpo0hok1zq35lAm7d
        KgYZEgkZWYiRuUryLl/jaI26EXhFUbHfRmmJyMJS5VTaPHXy38hSnn1DxDK3kaWp
        IK3eirZAyp37fn3h4tOlXzYPVCuJegB3jEedwvoQH6Ni0yCV8Y0MaPRNp8dfnx86
        jw0uFAl5hxdihaS21lDDlA123IwY/cypVcfzB3fSe28kVzLN/uMSXvEDjP06RCIk
        /p8rYHsmeFguooZw01TDvmWCfktgLMt0zGe3g/8h4F6rA+GdNDOM
        -----END CERTIFICATE-----
        """

    static let pssSignature = """
        VH3EURbRUeZ0lsfrMkEvOY6B8kiBzJ4bfAiVubjtL4ikkELms5K5JXlWRkIIj2yK
        J5gZ6kdqOs7gCmZ0q41LjEObF5Ql6OMqXvrhjfMs+3jOWlMJC3RB4MsACkrMwPfZ
        JP2XhmMPyY4GVC5GiYIPw06SYZoT9Ih58+HVRdNqN6G/cLpwKaqxjRsE/fcG5KTm
        i4LEmlvfjJrxnL6B3U3LyeagJ7G+/OmYVkdk2pTKNtGttRRdKv4St7GV85QpBlfH
        Ge7EUDVHWGif/6to7gy48RhH+9SQty26EGkz9QF5UhywVmcKANpgQ3DVtnEQ1F4k
        xwiiwslHA0+z82KkmWXqpQ==
        """

    static let pssMessage = "signed with RSA-PSS and SHA-384"
}

extension TLS.Fixture {
    static let unreadRoot = """
        -----BEGIN CERTIFICATE-----
        MIIBpTCCAUugAwIBAgIUX/U2FHz6kob7v++a75nOeQ79h3AwCgYIKoZIzj0EAwIw
        HzEdMBsGA1UEAwwUVExTIFRlc3QgVW5yZWFkIFJvb3QwIBcNMjYxMjI3MTgyMjIx
        WhgPMjEyNjEyMDMxODIyMjFaMB8xHTAbBgNVBAMMFFRMUyBUZXN0IFVucmVhZCBS
        b290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEcUGVkzNWI+7Ns80FXjqp1Jiq
        upTsbxnm/sVHI1BOrpGtWwOh9CNvR7cvIqEs6Lzc+aS835j37HUoxLg0LNv00aNj
        MGEwHQYDVR0OBBYEFFKlCeBbchIxa0fRNXhSM5SbvZlgMB8GA1UdIwQYMBaAFFKl
        CeBbchIxa0fRNXhSM5SbvZlgMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQD
        AgIEMAoGCCqGSM49BAMCA0gAMEUCIQCclvmWulKRhgmjkpVLoDd9dvK+Y31E9Mhq
        MPDFgoa1vAIgNOx4P9MpG0nM2hvzwZEnVob0/wJxnRBScCyFD0ThpF4=
        -----END CERTIFICATE-----
        """

    static let unreadIntermediate = """
        -----BEGIN CERTIFICATE-----
        MIIBuDCCAV6gAwIBAgIUBzjxBVf33B6zZ2AoOgMbxXnx5PMwCgYIKoZIzj0EAwIw
        HzEdMBsGA1UEAwwUVExTIFRlc3QgVW5yZWFkIFJvb3QwIBcNMjYxMjI3MTgyMjIx
        WhgPMjEyNjEyMDMxODIyMjFaMCcxJTAjBgNVBAMMHFRMUyBUZXN0IFVucmVhZCBJ
        bnRlcm1lZGlhdGUwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQS5NAkVjHNj5an
        keSo+DxaNMn9RXGVzZ0foRgBPqcvitndUP26S8bqitjbwR4VjH7YSE+Jve7pYsR4
        MWIR0EJko24wbDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwICBDAJBgNV
        HSUEAgUAMB0GA1UdDgQWBBQlRAtbBg66mxbhY5u9+1Sl86Is2TAfBgNVHSMEGDAW
        gBRSpQngW3ISMWtH0TV4UjOUm72ZYDAKBggqhkjOPQQDAgNIADBFAiB1aIHhLDaw
        tw6IzLep5WgrGHH/T0A7rLqeIyPmO2lvagIhAI04bz5ibJ+KTZu2gaEfPgmgxOOV
        K8+Q6gnrUS6j/w0j
        -----END CERTIFICATE-----
        """

    static let unreadLeaf = """
        -----BEGIN CERTIFICATE-----
        MIIB0DCCAXagAwIBAgIUP+dvB2LlPQ4tz8ajmT2gGk5hPYowCgYIKoZIzj0EAwIw
        JzElMCMGA1UEAwwcVExTIFRlc3QgVW5yZWFkIEludGVybWVkaWF0ZTAgFw0yNjEy
        MjcxODIyMjFaGA8yMTI2MTIwMzE4MjIyMVowFjEUMBIGA1UEAwwLc2VydmVyLnRl
        c3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATG4sC+8pxsXgbJy3OzBxrbO3J9
        8LxhHcPnGYwMJn015g8jEAB3HT9cXbOFLNrj5t6oQmOPiHpwzGxRD+RwM2Upo4GO
        MIGLMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsG
        AQUFBwMBMBYGA1UdEQQPMA2CC3NlcnZlci50ZXN0MB0GA1UdDgQWBBQGuJJZpOWH
        acJjn5WMoHjN3sNkrTAfBgNVHSMEGDAWgBQlRAtbBg66mxbhY5u9+1Sl86Is2TAK
        BggqhkjOPQQDAgNIADBFAiAxIZH+sTAmiKyhR4bz92az3C+sR1Jw8wwAUZwof23g
        0AIhAPAQwNeqTGUU0BjR+PS4ljPGTnwtZuYENRNQR4NZjvov
        -----END CERTIFICATE-----
        """
}

extension TLS.Fixture {
    static func encoded(_ certificate: IETF.RFC.`5280`.Certificate) throws -> [UInt8] {
        var serializer = ISO.`8825`.`1`.DER.Serializer()
        try serializer.serialize(certificate)
        return serializer.serializedBytes
    }

    static func altered(
        _ pem: Swift.String,
        _ change: (inout IETF.RFC.`5280`.TBSCertificate) throws -> Void
    ) throws -> IETF.RFC.`5280`.Certificate {
        let certificate = try certificate(pem)
        var contents = certificate.tbsCertificate
        try change(&contents)
        return try IETF.RFC.`5280`.Certificate(
            tbsCertificate: contents,
            signatureAlgorithm: certificate.signatureAlgorithm,
            signatureValue: certificate.signatureValue
        )
    }

    static func block(_ label: Swift.String, _ contents: [UInt8]) -> Swift.String {
        let text = Data(contents).base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN \(label)-----\n\(text)\n-----END \(label)-----\n"
    }
}
