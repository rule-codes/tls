#if os(macOS)
    internal import CoreFoundation
    internal import Foundation
    public import TLS
    internal import IETF_RFC_5280
    internal import ISO_8824_1
    internal import ISO_8825_1
    internal import Security

    extension TLS.Trust {
        public static func system() -> TLS.Trust? {
            var anchors: CFArray?
            guard unsafe SecTrustCopyAnchorCertificates(&anchors) == errSecSuccess, let anchors else { return nil }
            var candidates: [SecCertificate] = []
            for index in 0..<CFArrayGetCount(anchors) {
                candidates.append(unsafe unsafeBitCast(CFArrayGetValueAtIndex(anchors, index), to: SecCertificate.self))
            }
            let domains: [SecTrustSettingsDomain] = [.user, .admin, .system]
            for domain in domains {
                var added: CFArray?
                guard unsafe SecTrustSettingsCopyCertificates(domain, &added) == errSecSuccess, let added else { continue }
                for index in 0..<CFArrayGetCount(added) {
                    candidates.append(unsafe unsafeBitCast(CFArrayGetValueAtIndex(added, index), to: SecCertificate.self))
                }
            }
            var seen = Set<[UInt8]>()
            var certificates: [IETF.RFC.`5280`.Certificate] = []
            for certificate in candidates {
                let data = SecCertificateCopyData(certificate)
                let bytes = unsafe Array(UnsafeBufferPointer(start: CFDataGetBytePtr(data), count: CFDataGetLength(data)))
                guard seen.insert(bytes).inserted, trusted(certificate, domains: domains) else { continue }
                do throws(ISO.`8824`.`1`.Error) {
                    certificates.append(try IETF.RFC.`5280`.Certificate(derEncoded: bytes))
                } catch {
                    continue
                }
            }
            return TLS.Trust(certificates: certificates)
        }

        internal struct Setting: Equatable {
            var ssl: Bool
            var result: UInt32?
        }

        internal static func verdict(_ entries: [Setting]) -> Bool {
            if entries.isEmpty { return true }
            var trusted = false
            for entry in entries where entry.ssl {
                switch SecTrustSettingsResult(rawValue: entry.result ?? SecTrustSettingsResult.trustRoot.rawValue) {
                case .deny: return false
                case .trustRoot, .trustAsRoot: trusted = true
                default: continue
                }
            }
            return trusted
        }

        private static func trusted(_ certificate: SecCertificate, domains: [SecTrustSettingsDomain]) -> Bool {
            for domain in domains {
                var settings: CFArray?
                guard unsafe SecTrustSettingsCopyTrustSettings(certificate, domain, &settings) == errSecSuccess, let settings
                else { continue }
                let count = CFArrayGetCount(settings)
                var entries: [Setting] = []
                for index in 0..<count {
                    let entry = unsafe unsafeBitCast(CFArrayGetValueAtIndex(settings, index), to: CFDictionary.self) as NSDictionary
                    var ssl = true
                    if let policy = entry[kSecTrustSettingsPolicy as String] {
                        let reference = unsafe unsafeBitCast(policy as AnyObject, to: SecPolicy.self)
                        let properties = SecPolicyCopyProperties(reference) as NSDictionary?
                        ssl = (properties?[kSecPolicyOid as String] as? String) == (kSecPolicyAppleSSL as String)
                    }
                    entries.append(Setting(ssl: ssl, result: (entry[kSecTrustSettingsResult as String] as? NSNumber)?.uint32Value))
                }
                return verdict(entries)
            }
            return true
        }
    }
#endif
