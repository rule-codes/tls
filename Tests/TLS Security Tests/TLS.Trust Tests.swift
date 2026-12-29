#if os(macOS)
    import IETF_RFC_1123
    import IETF_RFC_5280
    import IETF_RFC_7468
    import ISO_8824_1
    import ISO_8825_1
    import TLS
    @testable import TLS_Security
    import Security
    import Testing

    extension TLS.Trust {
        @Suite struct Test {
            @Suite struct Integration {}
        }
    }

    extension TLS.Trust.Test {
        enum Rijksoverheid {
            static let leaf = """
                -----BEGIN CERTIFICATE-----
                MIIFFjCCBJ2gAwIBAgIQBUi8vbFmaufB9pYGqAL7SzAKBggqhkjOPQQDAzBnMQsw
                CQYDVQQGEwJJRTEhMB8GA1UEChMYRGlnaUNlcnQgSXJlbGFuZCBMaW1pdGVkMTUw
                MwYDVQQDEyxEaWdpQ2VydCBHNSBUTFMgRVUgRUNDIFAtMzg0IFNIQTM4NCAyMDIy
                IENBMTAeFw0yNjEyMDgwMDAwMDBaFw0yNzA2MjQyMzU5NTlaMFgxCzAJBgNVBAYT
                Ak5MMRIwEAYDVQQHEwlUaGUgSGFndWUxFjAUBgNVBAoTDVJpamtzb3ZlcmhlaWQx
                HTAbBgNVBAMTFHd3dy5yaWprc292ZXJoZWlkLm5sMFkwEwYHKoZIzj0CAQYIKoZI
                zj0DAQcDQgAEXzHVrqRs6wq0YVI7/AOd6MR6MSMrWM4iAqzL9LpqY9uUYDOVxR7b
                evo92fEgpkXPXmNoeoyk5u2eYPgTpDlua6OCAzgwggM0MB8GA1UdIwQYMBaAFETA
                OpbS3oUjruHnH5xn9OCNBUg4MB0GA1UdDgQWBBScmBEQGIzlOPmEGPcyEeKpDoCU
                DzAfBgNVHREEGDAWghR3d3cucmlqa3NvdmVyaGVpZC5ubDA+BgNVHSAENzA1MDMG
                BmeBDAECAjApMCcGCCsGAQUFBwIBFhtodHRwOi8vd3d3LmRpZ2ljZXJ0LmNvbS9D
                UFMwDgYDVR0PAQH/BAQDAgOIMBMGA1UdJQQMMAoGCCsGAQUFBwMBMFAGA1UdHwRJ
                MEcwRaBDoEGGP2h0dHA6Ly9jcmwuZGlnaWNlcnQuZXUvRGlnaUNlcnRHNVRMU0VV
                RUNDUC0zODRTSEEzODQyMDIyQ0ExLmNybDCBhAYIKwYBBQUHAQEEeDB2MCMGCCsG
                AQUFBzABhhdodHRwOi8vb2NzcC5kaWdpY2VydC5ldTBPBggrBgEFBQcwAoZDaHR0
                cDovL2NhY2VydHMuZGlnaWNlcnQuZXUvRGlnaUNlcnRHNVRMU0VVRUNDUC0zODRT
                SEEzODQyMDIyQ0ExLmNydDAMBgNVHRMBAf8EAjAAMIIBgwYKKwYBBAHWeQIEAgSC
                AXMEggFvAW0AfQDl42JH2S70raOFg7U1kdtyn8LwCuS2dFF00938aqJTiAAAAaJV
                zAexAAgAAAUAAPZZtAQDAEYwRAIgGfPQ1dbWgVpsvRKAX28XgrOQV/8g2FNYew11
                aAdY4BgCIH3FFQY/BfFHwGDuC64kgnCFV6olyG1BXII6Yv45HPHiAHUAABpdGhwt
                k3W2SFV4+C9xoa5u7zl9KXyK4xV7yt7hoB4AAAGiVcwIDAAABAMARjBEAiBbKzO/
                Xck9Z0nwUD3OjaULG2EUQHX5cLSqoPvtMbvTUgIgTWp9Tx2+TqaTmQVmonCpLXw6
                yTWeVhvWNQ4ovnFFu+IAdQBGojlnxg22RofGbz35mZR2k6amESCEV9VV5+PQodm2
                RgAAAaJVzAewAAAEAwBGMEQCIGbRTgbkaL9gpBdvp4Fcp0Nye545Xr0RzLYiLTB2
                sD0rAiAYvWKwGDRkgctYeHZ/qYfWSStmxEJ9AOzQZ7dNdL1V1zAKBggqhkjOPQQD
                AwNnADBkAjBTy0eRgR8tgSfaHnNc0NqDRgM5hW9P8YJwXHzkJMIVMvSrJAUG7Z2k
                kCDKrsJzrSkCMBDkONShbdYn79hNHASLP2pUhLMXxE3bBllr6n9lBSndgy2TLNyk
                49CMlEsv21+IpQ==
                -----END CERTIFICATE-----
                """

            static let intermediate = """
                -----BEGIN CERTIFICATE-----
                MIIDezCCAwKgAwIBAgIQCbsVi8/VpiAyE/DggrqUoTAKBggqhkjOPQQDAzBOMQsw
                CQYDVQQGEwJVUzEXMBUGA1UEChMORGlnaUNlcnQsIEluYy4xJjAkBgNVBAMTHURp
                Z2lDZXJ0IFRMUyBFQ0MgUDM4NCBSb290IEc1MB4XDTIyMDkxOTAwMDAwMFoXDTMy
                MDkxODIzNTk1OVowZzELMAkGA1UEBhMCSUUxITAfBgNVBAoTGERpZ2lDZXJ0IEly
                ZWxhbmQgTGltaXRlZDE1MDMGA1UEAxMsRGlnaUNlcnQgRzUgVExTIEVVIEVDQyBQ
                LTM4NCBTSEEzODQgMjAyMiBDQTEwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAR6AFpn
                GyBTtKZGHBXLkgbjXyJeNpm9MaA8Wd2so8yUQlawSdQqxkV/gY3r6Gp7pEPRjYHJ
                iVzX1MzPWwrBMyI3Wv5zj9ors6t0pXW1xnAbXXU2tZ+zGWTI3YP2y0ImtA+jggGK
                MIIBhjASBgNVHRMBAf8ECDAGAQH/AgEAMB0GA1UdDgQWBBREwDqW0t6FI67h5x+c
                Z/TgjQVIODAfBgNVHSMEGDAWgBTBUUVQWas+5yxa+iAiEgeAiHwRajAOBgNVHQ8B
                Af8EBAMCAYYwHQYDVR0lBBYwFAYIKwYBBQUHAwEGCCsGAQUFBwMCMHoGCCsGAQUF
                BwEBBG4wbDAkBggrBgEFBQcwAYYYaHR0cDovL29jc3AuZGlnaWNlcnQuY29tMEQG
                CCsGAQUFBzAChjhodHRwOi8vY2FjZXJ0cy5kaWdpY2VydC5jb20vRGlnaUNlcnRU
                TFNFQ0NQMzg0Um9vdEc1LmNydDBGBgNVHR8EPzA9MDugOaA3hjVodHRwOi8vY3Js
                My5kaWdpY2VydC5jb20vRGlnaUNlcnRUTFNFQ0NQMzg0Um9vdEc1LmNybDA9BgNV
                HSAENjA0MAsGCWCGSAGG/WwCATAHBgVngQwBATAIBgZngQwBAgEwCAYGZ4EMAQIC
                MAgGBmeBDAECAzAKBggqhkjOPQQDAwNnADBkAjA12bZUTrwbuIbalzsi9T/89yPl
                nDqpFl0AgAqKyj9t/wZJZrsue2oYKEtCbFQ0voMCMF2g2xmamSZC+gIfw9mZClH/
                yZfrR6sgSarJoFysYirnSBKHIZS49MCJBm5S6MWWzA==
                -----END CERTIFICATE-----
                """

            static func chain() throws -> [IETF.RFC.`5280`.Certificate] {
                try [leaf, intermediate].map { try IETF.RFC.`5280`.Certificate(derEncoded: IETF.RFC.`7468`.Message(ascii: $0).contents) }
            }

            static func time() throws -> IETF.RFC.`5280`.Time {
                try IETF.RFC.`5280`.Time(
                    ISO.`8824`.`1`.GeneralizedTime(year: 2027, month: 1, day: 1, hours: 0, minutes: 0, seconds: 0, fractionalSeconds: 0)
                )
            }
        }
    }

    extension TLS.Trust.Test {
        @Suite struct Settings {}
    }

    extension TLS.Trust.Test.Settings {
        @Test
        func `A certificate with no settings entry is trusted`() {
            #expect(TLS.Trust.verdict([]) == .trusted)
        }

        @Test
        func `A certificate the administrator distrusts is refused`() {
            let trust = SecTrustSettingsResult.trustRoot.rawValue
            let deny = SecTrustSettingsResult.deny.rawValue
            #expect(TLS.Trust.verdict([.init(ssl: true, result: trust), .init(ssl: true, result: deny)]) == .distrusted)
            #expect(TLS.Trust.verdict([.init(ssl: true, result: deny)]) == .distrusted)
        }

        @Test
        func `A distrust for another policy leaves the certificate trusted`() {
            let deny = SecTrustSettingsResult.deny.rawValue
            #expect(TLS.Trust.verdict([.init(ssl: false, result: deny), .init(ssl: true, result: nil)]) == .trusted)
        }

        @Test
        func `Settings for other policies only do not trust`() {
            #expect(TLS.Trust.verdict([.init(ssl: false, result: nil)]) == .unstated)
        }

        @Test
        func `A chain through a certificate the administrator distrusts is refused`() throws {
            for pem in [TLS.Trust.Test.Rijksoverheid.leaf, TLS.Trust.Test.Rijksoverheid.intermediate] {
                let certificate = [UInt8](try IETF.RFC.`7468`.Message(ascii: pem).contents)
                #expect(TLS.Trust([(certificate, .unstated)]) == TLS.Trust(anchors: []))
                var trust = try #require(TLS.Trust.system())
                trust.distrusted += TLS.Trust([(certificate, .distrusted)]).distrusted
                #expect(throws: TLS.Trust.Error.distrusted) {
                    try trust.validate(
                        TLS.Trust.Test.Rijksoverheid.chain(),
                        for: .dns(IETF.RFC.`1123`.Domain("www.rijksoverheid.nl")),
                        at: TLS.Trust.Test.Rijksoverheid.time()
                    )
                }
            }
        }
    }

    extension TLS.Trust.Test.Settings {
        @Test
        func `A root is public unless the user or the administrator added it`() throws {
            let certificate = [UInt8](try IETF.RFC.`7468`.Message(ascii: TLS.Trust.Test.Rijksoverheid.intermediate).contents)
            let builtin = TLS.Trust([(certificate, .trusted)])
            #expect(builtin.anchors.count == 1)
            #expect(builtin.public == builtin.anchors)
            let added = TLS.Trust([(certificate, .trusted)], added: [certificate])
            #expect(added.anchors == builtin.anchors)
            #expect(added.public.isEmpty)
        }
    }

    extension TLS.Trust.Test.Integration {
        @Test
        func `The system trust store holds anchors`() throws {
            let trust = try #require(TLS.Trust.system())
            #expect(!trust.anchors.isEmpty)
            #expect(!trust.public.isEmpty)
        }

        @Test
        func `A chain to a root that only the system trust store holds verifies`() throws {
            let trust = try #require(TLS.Trust.system())
            try trust.validate(
                TLS.Trust.Test.Rijksoverheid.chain(),
                for: .dns(IETF.RFC.`1123`.Domain("www.rijksoverheid.nl")),
                at: TLS.Trust.Test.Rijksoverheid.time()
            )
        }
    }
#endif
