internal import Cardinal
internal import IETF_RFC_5246
internal import IETF_RFC_8446
import Stream

extension TLS.Reader where Below: ~Copyable {
    enum State {
        case open, ended
        case failed(TLS.Error)
    }
}
