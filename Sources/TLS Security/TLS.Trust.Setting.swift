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
            var given = Set<[UInt8]>()
            for domain in domains {
                var added: CFArray?
                guard unsafe SecTrustSettingsCopyCertificates(domain, &added) == errSecSuccess, let added else { continue }
                for index in 0..<CFArrayGetCount(added) {
                    let certificate = unsafe unsafeBitCast(CFArrayGetValueAtIndex(added, index), to: SecCertificate.self)
                    candidates.append(certificate)
                    if domain != .system { given.insert(contents(of: certificate)) }
                }
            }
            var seen = Set<[UInt8]>()
            var judged: [(certificate: [UInt8], verdict: Verdict)] = []
            judged.reserveCapacity(candidates.count)
            for certificate in candidates {
                let bytes = contents(of: certificate)
                guard seen.insert(bytes).inserted else { continue }
                judged.append((bytes, verdict(on: certificate, domains: domains)))
            }
            return TLS.Trust(judged, added: given)
        }

        private static func contents(of certificate: SecCertificate) -> [UInt8] {
            let data = SecCertificateCopyData(certificate)
            return unsafe Array(UnsafeBufferPointer(start: CFDataGetBytePtr(data), count: CFDataGetLength(data)))
        }

        internal init(_ judged: [(certificate: [UInt8], verdict: Verdict)], added: Set<[UInt8]> = []) {
            var trusted: [IETF.RFC.`5280`.TrustAnchor] = []
            var known: [IETF.RFC.`5280`.TrustAnchor] = []
            var distrusted: [IETF.RFC.`5280`.Certificate] = []
            trusted.reserveCapacity(judged.count)
            for entry in judged where entry.verdict != .unstated {
                let certificate: IETF.RFC.`5280`.Certificate
                do throws(ISO.`8824`.`1`.Error) {
                    certificate = try IETF.RFC.`5280`.Certificate(derEncoded: entry.certificate)
                } catch {
                    continue
                }
                guard entry.verdict == .trusted else {
                    distrusted.append(certificate)
                    continue
                }
                guard let anchor = IETF.RFC.`5280`.TrustAnchor(certificate) else { continue }
                trusted.append(anchor)
                if !added.contains(entry.certificate) { known.append(anchor) }
            }
            self.init(anchors: trusted, public: known, distrusted: distrusted)
        }

        internal struct Setting: Equatable {
            var ssl: Bool
            var result: UInt32?
        }

        internal static func verdict(_ entries: [Setting]) -> Verdict {
            if entries.isEmpty { return .trusted }
            var verdict = Verdict.unstated
            for entry in entries where entry.ssl {
                switch SecTrustSettingsResult(rawValue: entry.result ?? SecTrustSettingsResult.trustRoot.rawValue) {
                case .deny: return .distrusted
                case .trustRoot, .trustAsRoot: verdict = .trusted
                default: continue
                }
            }
            return verdict
        }

        private static func verdict(on certificate: SecCertificate, domains: [SecTrustSettingsDomain]) -> Verdict {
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
            return .trusted
        }
    }
#endif
