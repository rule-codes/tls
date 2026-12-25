#if (os(macOS) || os(Linux)) && !DEBUG
    import TLS

    enum Fixture {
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

        static let clientKey = """
            -----BEGIN PRIVATE KEY-----
            MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFxSPCn5GcxpWbgbo
            CGSEeiHYNFN1W4f6ORoooreNR7OhRANCAASS6KDd2xQg1RsomwLrt38RA+YUca3n
            PSEs5nv/4cczpg0T5P9t9bxr2PVaCBBqCcVhHKCi+TkkOcA8cy55bwiL
            -----END PRIVATE KEY-----
            """

        static let server: [Byte] = octets(
            """
            160303007a0200007603034b08d6010ef429878b0e7ea986dc0aea6cb8f06fb950ad3f7532e10477d26a282060616263
            6465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f130100002e002b0002030400330024001d0020e7
            1a05257c200ea609d6414b533fad9198e1dbe5469c9fe161ead0b0a379e67c140303000101170303002695e32fbfa90a
            f0c929efa7201f8fb2d4eff9ed29b82e2b437acc8338f5a4e58ce4bffcdb3f7117030303902afae4309e63d69bbe11ca
            62fe6fd0ad253927b9e0af347c42fda0d4ff3a151864f08914139327a26af59bc52f1664dff8520ab4eb2ad7d031adca
            1c0bb957cce7ce3a675714979bbd1fb659fb881d0380dccf31026c42cf3a162d7b0c2842e6d495dcd5463cd9b9cb0d31
            8d915fc57fdc92d2a29135bbca54cab02d529b6e838eb6daaa4b8006d9e0ec0f607cc17a9c06065dd6725175348a36bd
            f6eca8831c663bb88879603e4b46e04ee855cbb01596c9e052198dadf7a795ffc74dbbe62fe58eeeae2e1c0af2fe006c
            ce9761ddf3b2dd2a3de9fe17fa3c76b49fc6e50effa665f901b0f18f230cc65e9cbf6445fc68ca44b22bb75d7c58c04f
            b766abc408af3208e953b4c4d74e8ae815fd388b1be6d800961a635593b2cd9e8dfd74bdcacedadecf0e1e9cd1aea1c3
            9de2e71821582eb40ad0caec4ef21e068bab62f9df57b8bc22d17054fb426acf34203cffc532725415d873d1af5d3f80
            034617707a5786dc4b2cccc84f1de81598d8858d1328131f09966f9a5789cae9b9e63f5b762a1a398103005713a2d4a8
            8acfc12eccfab58d5d66cd7e13506ff7c31e35d6159babbc39ba3dedb1396e67b3db0f5e2a2d65406ea6454530aec966
            203840afd293a44febe2f43728bae1529ffeb82c0ef4ff44b2f1b29b2ff208d6f0dc3bb13ecc3c607302514b839f44d1
            aa05ac2079f95c79dff3f68d0669143bd66f99e456b441cb0588eb0e4b79914408b6c2ea09e7e6446672515728008324
            7b2f3418a039f2076f81a1e4f502c45ea2e2664acac5558fa257cd20eaaec275b99e00bfd7a03aad9da64235fb84bf62
            47a3cbb39162503bc6f5158838313e6684f72e936d97cad47077341105fde60f35667d4e9cd2260571b2b966063e6548
            df6e17d56fa1d44971a3266ba280597ef54a729ae127bcb01945038b15e7c2afbbaf4efecdbd810e3273c7091b4bed87
            51bda81b2508772012372a4449ad3838ab8535ff9caa76646c7d9a5e8245258e51270e6f589742430edc4c6ede72a471
            cee658817a2b8ad9ba7e019dcd70425ee449a3683b1176528daf5cf0623f583f5a333620268bcb59ff36f7b1ae740c8c
            c8001c8c18aa2d0d948466c1637526039ed4e2940393c0cbdd1946a989f835fa42f78045f009115890e523be067785e6
            b66f8b319525c10e6f6c5c58c6a4a7cd81a812d7c41f1f6c7be406bfb869722f6d848985b124aadb08a614c5b6c3bae5
            4c9a7648e16952a984e4fa78de2c1357a6685195d9712799b046bb3f13622c313318f85afd170303006132a7c4bf50b6
            a03b2ca2cfe888d6ef37125857f366eba2c0e336897848bc3a9bb078a559205d6b1eef9c0a62043db4e60657412ac364
            c86adfea2d13a81c90eb4da33c1c992db44a3f3d695937bcf8d2a7e33f302c9f17c9f6d14852270e8185681703030035
            f7bc28d9504ad76090177cb120b32e22cf3789a2fc0cfd759be5885b96df11a42bcb6be0b60d3c0ae8edca0e79ab9463
            92c45ad8c317030300fa6c2535ca2b2020fb6d3cc3bf16d02bad45a43ec569a12fb1576401f83e97468fae56cf21a2c9
            5850b0fb6f324b129690a0caf1c157d2d7b61ca80043e4cf7ef6568fc5b59371193ef64a6d8e29134ff3e47a4fa095bd
            ef13416ccab7e9769227f8883752262ed3308c2904f24fb40c76659880cdf97bd3441b4c115a7d9808d3b744fe909ead
            3223f7f09e90f3fa20b1882de6a431853e2d9cab678cd02007923008790e969e4419f632e71d28fd8c9037da83b7d660
            afbbc5cc78827a9a0e1fb28777fd0be2761f4a51c8176a9e9675f5d8463e02eb498a5eb2cca5b139199f0c0cf8ddf026
            dc447fa6e7e87672993ecddf88214a2c0ab86fac17030300fa95adaeeb95e8f62d8282c287f2f27c3a020a69b7db7ba5
            ac0d89099a8ebc637c0b8fec0e74ebde797fc97a53c24748043888becaad78b68386593ce5f9a46ee302f560f6ef1b00
            16d4e3dc46ee107af09fd9a5c3970c834a927c5726c6569974a29def24cac0138bd5bfd6d50071263e67759acdd30001
            457d9626f203897cff550348415f394c79e427a151ac9b8577b36894605691a80a5fc8d55a7f813ef618d6852981ee31
            f1509e750debe20441439065799e07559d456db72c96bd9cfef74375724d7f877e37c17c38b74277246240de86f67b0f
            b3d9f11f594f1cddb38de2d12994fa8e74691ca8b1f1f784251ac7eadde4208802a60d1703030017ee0f16bfa4cacc2c
            83f74771f21ac3ef43a60ca7517168
            """
        )

        static func octets(_ hex: Swift.String) -> [Byte] {
            let digits = hex.utf8.compactMap { UInt8(Swift.String(UnicodeScalar($0)), radix: 16) }
            return digits.indices.dropLast().filter { $0.isMultiple(of: 2) }.map { Byte(digits[$0] << 4 | digits[$0 + 1]) }
        }
    }
#endif
