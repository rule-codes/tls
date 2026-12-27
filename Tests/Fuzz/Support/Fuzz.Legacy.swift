internal import IETF_RFC_5246

extension Fuzz {
    struct Legacy {
        let client: IETF.RFC.`5246`.Random
        let server: IETF.RFC.`5246`.Random
    }
}
