#if os(macOS)
    internal import TLS

    extension TLS.Trust {
        internal enum Verdict {
            case trusted
            case distrusted
            case unstated
        }
    }
#endif
