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
        MIIBdTCCARygAwIBAgIUa5hrICmbd2ib/qmg1/pvBg9mBLYwCgYIKoZIzj0EAwIw
        GDEWMBQGA1UEAwwNVExTIFRlc3QgUm9vdDAgFw0yNjEyMTUyMjMwMTRaGA8yMTI2
        MTEyMTIyMzAxNFowGDEWMBQGA1UEAwwNVExTIFRlc3QgUm9vdDBZMBMGByqGSM49
        AgEGCCqGSM49AwEHA0IABAsm5sBHPtLwr81FH9tN3eHYvwdB/B5j9f3rj8jmXW1w
        0SzRER/X58oCt6gNciPCDG3ngaE2hzkZp4vM/gIuAzejQjBAMA8GA1UdEwEB/wQF
        MAMBAf8wDgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBTwp1X6C6SMBn/jLANI7Ukx
        hymdhjAKBggqhkjOPQQDAgNHADBEAiApEL8MLVG3tlMkSW91Ln9s0avsXnIhnbff
        EB+SHMlcOwIgVJG1p96EJY2yGi18DgWJtCzYIuJ9kn71nyCSy/DpchQ=
        -----END CERTIFICATE-----
        """

    static let intermediate = """
        -----BEGIN CERTIFICATE-----
        MIIBozCCAUigAwIBAgIUTk9TBsKekHm4Kkk0/XWTaU6uwa8wCgYIKoZIzj0EAwIw
        GDEWMBQGA1UEAwwNVExTIFRlc3QgUm9vdDAgFw0yNjEyMTUyMjMwMTRaGA8yMTI2
        MTEyMTIyMzAxNFowIDEeMBwGA1UEAwwVVExTIFRlc3QgSW50ZXJtZWRpYXRlMFkw
        EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE8r3Xi5uuaNYkin1A1l1TALGXbbgp1UW6
        BKzLYwNBO5MBtyV0fJoBqyQDukJJY+2u//A6+hh5EbQ+C0QDIfa0kKNmMGQwEgYD
        VR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFAcRSXco
        Yme2slwae5BR0B/BSVp9MB8GA1UdIwQYMBaAFPCnVfoLpIwGf+MsA0jtSTGHKZ2G
        MAoGCCqGSM49BAMCA0kAMEYCIQDmMrau+VRLTu/n2IoSaZA3DPK0k8xYeeiKVlI4
        ZfH2DwIhAMzvIC8BbgLfUJnZVCKbW2OARoctcuIWlp0FmOLtusdc
        -----END CERTIFICATE-----
        """

    static let leaf = """
        -----BEGIN CERTIFICATE-----
        MIIByTCCAW+gAwIBAgIUc2GI4MQ7Xg3WwcbH1aTtR9HxYqMwCgYIKoZIzj0EAwIw
        IDEeMBwGA1UEAwwVVExTIFRlc3QgSW50ZXJtZWRpYXRlMCAXDTI2MTIxNTIyMzAx
        NFoYDzIxMjYxMTIxMjIzMDE0WjAWMRQwEgYDVQQDDAtzZXJ2ZXIudGVzdDBZMBMG
        ByqGSM49AgEGCCqGSM49AwEHA0IABJ7XkbR2wrnUl/2Yk8XtKHIEoMXLcb9rt97U
        8VP9wP15RpEmrjmdIMhnbl1TiiK67zM0+UnpCFRMus+PVw/XgQyjgY4wgYswDAYD
        VR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEw
        FgYDVR0RBA8wDYILc2VydmVyLnRlc3QwHQYDVR0OBBYEFF0v5zogkXv+49JJOh28
        NIIsQUKdMB8GA1UdIwQYMBaAFAcRSXcoYme2slwae5BR0B/BSVp9MAoGCCqGSM49
        BAMCA0gAMEUCIGbufBT4HPdlz0Un9uSDZ39GQlL17LzSMa0dkkTigVDyAiEAvzxY
        gLUvB04fuxDDEXtN7QARLdraw+lH862EtuDCZDU=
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
        MIIDCjCCAfKgAwIBAgIUPB4VMed3OtBUOx0y6QakuRQzRHIwDQYJKoZIhvcNAQEL
        BQAwHDEaMBgGA1UEAwwRVExTIFRlc3QgUlNBIFJvb3QwIBcNMjYxMjE1MjIzMDE0
        WhgPMjEyNjExMjEyMjMwMTRaMBwxGjAYBgNVBAMMEVRMUyBUZXN0IFJTQSBSb290
        MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA1/+8ovriJi/CvxZ8lPtv
        TDRGnzXQFe/cSrYZ+upZYR/kz8Rs04Pr1qc2H3450BqsqDcOD95Sxwa/n6SiORYd
        3MpFJONPUr62Y38JZ2OWOZUQdEVGLVBp4j6Y/uLNVf0PqMzPRwo9czgYaBX2AgxP
        h8Y4DF+Puxmi9Kl/L5PmlpAY8gE4VFKPNR5+HfZM3t7wQDn7EWI7wutbkYyxPajc
        YBA2g8XZ9npPJMs8OSqi6VnlLGRC1ckt05G7zn6rFkOGQ8cCsdqQIdAtnCP5WKH0
        1MOG6C61H99GUBq8yUuPvj4vjvPCBHBnzItu9pSYMmpNGBi29m6WaNLUNg2cEcPO
        0QIDAQABo0IwQDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAdBgNV
        HQ4EFgQUY0MlnDmalDBYhTTMbBWzI4cqtb0wDQYJKoZIhvcNAQELBQADggEBAF9z
        ZjVtYGeau5u8c37Ld7jnZA2rN150sr7Vu9g5YmblbvFHDuc3LVpt3tlnvxfg0fbT
        e7Lf4F0EQ0jRWdAAkrnK6eRXf1PQONqWhP2dq9xqMN2WNnKFWOeBjDnoki42KT3U
        E/7kKzXawkkOcRCQj0Zkg/qqfYkilpTKHgIcfHYncUkBO4uUtSM9M6pChVPzqoum
        QNfVQO4DCpWCTfWGQoGE+2OlpVOw8m9+Gkyd9qS7Axb2zscRZfWwFiQ4MefllP8R
        gxjEELDRpRyLsKB/sZ26TiZDsyhCwVnuZGcNcmzMGUGJc1LX61HglRkIB47BCErK
        YSPD+Mf2k8n8wtAklqk=
        -----END CERTIFICATE-----
        """

    static let rsaLeaf = """
        -----BEGIN CERTIFICATE-----
        MIIDUTCCAjmgAwIBAgIUNVDhwi/MjuB5XY0s9bMVAOTGaBYwDQYJKoZIhvcNAQEL
        BQAwHDEaMBgGA1UEAwwRVExTIFRlc3QgUlNBIFJvb3QwIBcNMjYxMjE1MjIzMDE0
        WhgPMjEyNjExMjEyMjMwMTRaMBYxFDASBgNVBAMMC3NlcnZlci50ZXN0MIIBIjAN
        BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAw6+JUdRQ4WFulkH5gZO1AZGbNCz7
        wxfjE/zEOnkrM7fjvL5GX9axCh4Je2ioRz7mLeup9IBNIihx8B6+4Fna+XKEYk1X
        XhVRhxnuOCwmRPrnOxxTqf/aR+sxyWZTN6Xr3s2OadeEB3UYMiXyixbJbg77O9xf
        /KzBI7/7/PYAFl311Ub4VXaxUVPZCAImjNhG9rD2mcKGce93i4Cs7Ea/vjbPHKMQ
        dFr8V2EB+GKDgtbowHjWAVv2DvVSU6GY5Q/UaCv412P9mAYyJ8wq/MQUYXqv6Ov+
        lj2YUoaw6eqFwoX7OJddbNyduz/RvLurR099k7AyQaEMpegOooKZ+NCn/QIDAQAB
        o4GOMIGLMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoG
        CCsGAQUFBwMBMBYGA1UdEQQPMA2CC3NlcnZlci50ZXN0MB0GA1UdDgQWBBSxbVlQ
        EwA51fG/UmBG0l8C8/16yjAfBgNVHSMEGDAWgBRjQyWcOZqUMFiFNMxsFbMjhyq1
        vTANBgkqhkiG9w0BAQsFAAOCAQEAhvNvvOg4jymQZsKfGF1RaNB0UdKObKGjym9H
        jbCMGj3nlsAvmr+S1Z3Bd1O7eHCXdt9hjZIklaDLuKylkrdfeDI7YXeYGUDsDB9G
        ZTrdSFomv5w+HmRzwpxgm+ozmsHof83IhjAnBLsjIMtvs374nWjX/Lws46zbCmjt
        vfsWH1DLymnDx7wri1xzdDoGr4/WqWTZHrQ1lURUUAwmoi/GgKmoqodY/RvjFLyL
        QHXomaenf5A4ERNbljdqLXP3hjRRWgBQF7ZRmfpaDDxxRcVouQuSIrNC2/D0yssj
        6t3bdmY8O1x41PkS/aWgJd2o/+O7CwD2WesURTFoe+yGQN6ARg==
        -----END CERTIFICATE-----
        """
}

extension TLS.Fixture {
    static let requestRoot = """
        -----BEGIN CERTIFICATE-----
        MIIBjzCCATSgAwIBAgIUcoroUNy9DJjE0QIarhEhW8dpUlUwCgYIKoZIzj0EAwIw
        JDEiMCAGA1UEAwwZVExTIFRlc3QgQ2xpZW50IEF1dGggUm9vdDAgFw0yNjEyMTUy
        MjMwMTRaGA8yMTI2MTEyMTIyMzAxNFowJDEiMCAGA1UEAwwZVExTIFRlc3QgQ2xp
        ZW50IEF1dGggUm9vdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABEKFEVuF84D6
        tVVivETBtDcJLoUDWhIhroXzWDtltd8v+gXeO2+y8qiW0Q+RI3WvnwVDpteFISES
        qSiYxJ38jCKjQjBAMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMB0G
        A1UdDgQWBBSd63xx89n3PM14WmKLxxSIMe5fzzAKBggqhkjOPQQDAgNJADBGAiEA
        kY75Cw+KsWd0I89pH0Xc80ECZl1gBxgN7SrB3V6G51ECIQCtTv/bCsqPGIcsG25S
        Dlsn+1iE2isxbC1vV2fjWKiF0w==
        -----END CERTIFICATE-----
        """
}

extension TLS.Fixture {
    static let p384Root = """
        -----BEGIN CERTIFICATE-----
        MIIBvjCCAUWgAwIBAgIUCkUa9TqrY4b1k95o7oj0dVy7XicwCgYIKoZIzj0EAwMw
        HjEcMBoGA1UEAwwTVExTIFRlc3QgUC0zODQgUm9vdDAgFw0yNjEyMTUyMjMwMTRa
        GA8yMTI2MTEyMTIyMzAxNFowHjEcMBoGA1UEAwwTVExTIFRlc3QgUC0zODQgUm9v
        dDB2MBAGByqGSM49AgEGBSuBBAAiA2IABLHYqWgtwssuLoku1X5ko1GmEwjoJHW1
        9/+GRIxmcfY5EOrlqhUe/UoyT03i2a7rgZf0nw1OP7yi3EmxG8XSyKoGNBOwIb+n
        W2zyEFOvsb4DrFN2w0sr04cgPVZ74O/SOaNCMEAwDwYDVR0TAQH/BAUwAwEB/zAO
        BgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFKTMfQ6UE1QSHzWFTpWxkSEKkIltMAoG
        CCqGSM49BAMDA2cAMGQCMA0gaG3I3nzTpH9rZZKlJdFjrZZ6cX+WKsP90U1kdPAT
        M5Tc+SYznR3W2N/lwRIbtwIwA8EfLlZSBTly5nYNGbArL5sN0D22NMemIgsW4U5y
        aXs/lYbIT2U+p5g6rrlzeMoG
        -----END CERTIFICATE-----
        """

    static let p384Intermediate = """
        -----BEGIN CERTIFICATE-----
        MIIB7DCCAXGgAwIBAgIUftwabv6hP3/0nXKWULC2ffCRS6AwCgYIKoZIzj0EAwMw
        HjEcMBoGA1UEAwwTVExTIFRlc3QgUC0zODQgUm9vdDAgFw0yNjEyMTUyMjMwMTVa
        GA8yMTI2MTEyMTIyMzAxNVowJjEkMCIGA1UEAwwbVExTIFRlc3QgUC0zODQgSW50
        ZXJtZWRpYXRlMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEh7ncNulpx6GaHnT6iNg4
        x9iEEV0bns2ARr2UcBD0+eqoD6lk4HNHvWudqQqwL+xY4BGlRKP6iU9+HXMvCUda
        0IZYxYS0WBvQoJBmhuXXFRDf8FpihvrbFHu0vahovps5o2YwZDASBgNVHRMBAf8E
        CDAGAQH/AgEAMA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQUGGZE1QQy8Q4chDTp
        Fr/F3AAsJX0wHwYDVR0jBBgwFoAUpMx9DpQTVBIfNYVOlbGRIQqQiW0wCgYIKoZI
        zj0EAwMDaQAwZgIxAMGM8ZVtNaT9lpRwmqto2qiiNr2DCBKHvAz80G+FD+xR8UOE
        Pb/Wj0HCB9QaRE+uagIxAPK0FV4QcqMb41/3zj6W1wrB1265guCZgBY+ry15j1Pb
        UlvdPx61195igxyTL2GjJQ==
        -----END CERTIFICATE-----
        """

    static let p384Leaf = """
        -----BEGIN CERTIFICATE-----
        MIICDDCCAZKgAwIBAgIUatX+Zrl8KekU43ojMYow3tADHXkwCgYIKoZIzj0EAwMw
        JjEkMCIGA1UEAwwbVExTIFRlc3QgUC0zODQgSW50ZXJtZWRpYXRlMCAXDTI2MTIx
        NTIyMzAxNVoYDzIxMjYxMTIxMjIzMDE1WjAWMRQwEgYDVQQDDAtzZXJ2ZXIudGVz
        dDB2MBAGByqGSM49AgEGBSuBBAAiA2IABKKouoPYFW/mzrzVrJn5i8I0+5njVsO9
        8fullGzpmqUC6XXePZiqtdvFe1PZS/I4KhhPPbgYhp23nwpYe5aUlPTU5MOrV6lj
        pmZegRKpxHwdMYgV9DykembTLs3Bprh/aqOBjjCBizAMBgNVHRMBAf8EAjAAMA4G
        A1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAWBgNVHREEDzANggtz
        ZXJ2ZXIudGVzdDAdBgNVHQ4EFgQUAuuG8Oc2lJ1nLgyo59+b0LS50I8wHwYDVR0j
        BBgwFoAUGGZE1QQy8Q4chDTpFr/F3AAsJX0wCgYIKoZIzj0EAwMDaAAwZQIxAMxF
        e2r5qv7ru7I/xd6GrysOENjPO5tefDD7+HiLyY5JCVfn8+AjtlXbhc3FagbqKQIw
        cD68TKxsWkyPCh/6kl/CNgrYysath0eI6K7lKJNjM9r8jyzIajrFkg5mdjtHk5hD
        -----END CERTIFICATE-----
        """

    static let sha512Root = """
        -----BEGIN CERTIFICATE-----
        MIIDEjCCAfqgAwIBAgIUcUuHk6ME8A31/GFMsF/mgMmXZnEwDQYJKoZIhvcNAQEN
        BQAwIDEeMBwGA1UEAwwVVExTIFRlc3QgU0hBLTUxMiBSb290MCAXDTI2MTIxNTIy
        MzAxNVoYDzIxMjYxMTIxMjIzMDE1WjAgMR4wHAYDVQQDDBVUTFMgVGVzdCBTSEEt
        NTEyIFJvb3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCR7qez/UEX
        VgVSCNWKip5iUd/fUad38mKEX+txPdEnTMrYuD+jFcRdHYl/s28ZSyqy3s8sdzLH
        lEzWHdPnKDSqdz9933l3OfgJkv3M8aki+94RooNbNponqEIOn5mvwxhp9Na6GZ+/
        /NWbgOmtjEPypLedE1Zj+nDS9sXoxiOpxEAIMPvIVEIflMEd0X4qc3Z5echYI+WK
        UGl1JWRhdo8MHahO5n12fCDCAeAfNm5n8nwRmcDi1XbKYarBbU0ehGEuaoyTetpH
        DKct43uELbeqFFYKOw1AO0K6cnKxgggQPU098xjfFGx7Y0Mv32sqmDuy1eLmA4Pw
        uX6gnsSR522NAgMBAAGjQjBAMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQD
        AgEGMB0GA1UdDgQWBBRdru3R6nadY/YQfAaF1LO/GS3QeTANBgkqhkiG9w0BAQ0F
        AAOCAQEAXfL06QXMiGPUq9Cpebh2LnZ9MCipUtktuxJ+crfUKfqPgDdjEiZnJgzK
        kW/ieVsCmHY7teIW+hGSxxV0Gz24pPsEnn+7lOYaSSLGMAloXjWZ3JMeqKjIGn9J
        sLu+3yRFTgRjaMv8Q5coDCZshhwG1oOnq53qheJ/dujTFMMq0nuvh64Xxi6s4z+V
        Hxwito2QuDbmeoJhDuX+6UyjgPfOvtw+1kxY4xEt6fNkKlomVt6s7ucFCOMv5qLB
        CITsHtUh+9HOzvmhu6Pq7NHHEDqSlTiAJFIp1RWpHub7f8yr9MIjHIW9rb4ONvPw
        EJ3Ko1FAHJEDh+Dqs+J4cK8eGkzhkw==
        -----END CERTIFICATE-----
        """

    static let sha512Leaf = """
        -----BEGIN CERTIFICATE-----
        MIIDVTCCAj2gAwIBAgIUWRRaPLdbvvf1rfxzo9xJUB11s1gwDQYJKoZIhvcNAQEN
        BQAwIDEeMBwGA1UEAwwVVExTIFRlc3QgU0hBLTUxMiBSb290MCAXDTI2MTIxNTIy
        MzAxNVoYDzIxMjYxMTIxMjIzMDE1WjAWMRQwEgYDVQQDDAtzZXJ2ZXIudGVzdDCC
        ASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMuwM6+QoHROof5KUBygocQu
        d2OLiSl+WaVtvG6CZ5tgU+0xK8JxV/Bpebi34lXE8G662R4Ao7jOV7wDlLGK53jA
        WNU4pe7fJ0hQvVJm41DtvPBPRvftYkM2vkmBLDp7MXIZdgj88NeEakplORmKPH2a
        bwwoFS3WuLDGRTmpSCB3bW6Y/bhiInyqHsjzZP08tIGhTY0hvyeH3vfFYjxfAIGG
        6N5qzxQ26cZi3ySMRvRL88uu+XUpnNIkQVnqLQnI845Gl/y+B4pJahwZO/eGnLvm
        AwJmY0Ywd6ouU1lNjJROgiLhIKESyfpvXrbg6kiKfpFga6z9MorwzJhoP8MB+q8C
        AwEAAaOBjjCBizAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUE
        DDAKBggrBgEFBQcDATAWBgNVHREEDzANggtzZXJ2ZXIudGVzdDAdBgNVHQ4EFgQU
        Sf9Boqs6xnTnt7QjidWDDPyL4u8wHwYDVR0jBBgwFoAUXa7t0ep2nWP2EHwGhdSz
        vxkt0HkwDQYJKoZIhvcNAQENBQADggEBAB3ChlPPGsIVwFeKr1yiWD8Esn+3/C8x
        K/IlLUROCehp8N8BsNhGJzTdDbEnPvM4AZmRG6g8kpytrPNkqzIWwRTEiuTswKOp
        yvTzaVAOGO1sQgZWw1dcQJQvM1vWtYPLJ0BU07XN6dJ7riiR77ruXo84tyZPQZkr
        Cx0jHpYeiRRnxv1dR9TbnUX+cAYOU9t0GUC4VNBe8Hut++gXfEeOO2bkwI707QRh
        jqN+v4zVJTsjn5ZPUY6mosi13rcZHDXa0ADmi70uPEwZF1ayYs2yRjX2Zny+mGj5
        FVxQe6l6xGLnTqHuYdP1rIOrNtZ2CAj5O0eqgZCnJd9XIVUtRyCyY8w=
        -----END CERTIFICATE-----
        """
}

extension TLS.Fixture {
    static let authenticationRoot = """
        -----BEGIN CERTIFICATE-----
        MIIBrjCCAVWgAwIBAgIUUWoJmcRVpdzWqzFLafKziA5dlNgwCgYIKoZIzj0EAwIw
        JDEiMCAGA1UEAwwZVExTIFRlc3QgQ2xpZW50IEF1dGggUm9vdDAgFw0yNjEyMTUy
        MjU5MTNaGA8yMTI2MTEyMTIyNTkxM1owJDEiMCAGA1UEAwwZVExTIFRlc3QgQ2xp
        ZW50IEF1dGggUm9vdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABJj0SZ2eGtBN
        Q0DU6zhTp4lOcFCYZtdLy8HYR2KwxlzyI3tip/vRjslPw6OOutB3NOvReAKd61kf
        Ea2/hkuF7z2jYzBhMB0GA1UdDgQWBBTQNaFTk4S3CswyCrDrqPmgCdwJyTAfBgNV
        HSMEGDAWgBTQNaFTk4S3CswyCrDrqPmgCdwJyTAPBgNVHRMBAf8EBTADAQH/MA4G
        A1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAgNHADBEAiAMBLyXQwD3Xa/i0uf6bzlJ
        FztAUDmAvExa4ciWs0p1qQIgZUH9y1eAHg2g205qY/e+H6X0HhGk/9KDz51Qxqdl
        80I=
        -----END CERTIFICATE-----
        """

    static let clientCertificate = """
        -----BEGIN CERTIFICATE-----
        MIIBtjCCAV2gAwIBAgIUeElvyZlC7dgGssEP5sPsVkLqsaowCgYIKoZIzj0EAwIw
        JDEiMCAGA1UEAwwZVExTIFRlc3QgQ2xpZW50IEF1dGggUm9vdDAgFw0yNjEyMTUy
        MjU5MTNaGA8yMTI2MTEyMTIyNTkxM1owGjEYMBYGA1UEAwwPVExTIFRlc3QgQ2xp
        ZW50MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEZZb82rixvOxojC7rQgBp7i9X
        M1URRIKwoofR9fqDP1tvZyTyzJRglQmk0lt1duzWXhj6i2a2kBrdJmiTjNjmEqN1
        MHMwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYB
        BQUHAwIwHQYDVR0OBBYEFNe76SFBLhoh3OBl5jtnwAx9Qc3OMB8GA1UdIwQYMBaA
        FNA1oVOThLcKzDIKsOuo+aAJ3AnJMAoGCCqGSM49BAMCA0cAMEQCIE176HwIIoMw
        JGqkjqnCy8vX5Pz/RlQCDMvy839Tqyr7AiBsYZ6Q2aY+FABZxKwekyN/Riivmdu1
        BrD9R4AZa8aqGA==
        -----END CERTIFICATE-----
        """

    static let clientKey = """
        -----BEGIN PRIVATE KEY-----
        MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg3mOm0j7CKnSHWKrr
        q8Kypn1zt1TVI3wHM3z48lvS/IKhRANCAARllvzauLG87GiMLutCAGnuL1czVRFE
        grCih9H1+oM/W29nJPLMlGCVCaTSW3V27NZeGPqLZraQGt0maJOM2OYS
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
