# tls

A TLS 1.3 client over the rule-codes standards

Class: composition.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €1,000 a year.

## Pinning

A `TLS.Trust.Pin` states, for a host name with or without its subdomains, which public keys the client expects, each by the SHA-256 of its `SubjectPublicKeyInfo`. Set them in `TLS.Trust.pins`. At least one of the keys must stand in the validated chain, or the handshake fails with `TLS.Trust.Error.unpinned`, which names the keys that were seen. A pin replaces no other check, and an empty set is not a pin.

State more than one key: the one in use and at least one in reserve, so that the key can be changed without locking clients out.

Every certificate for the same key meets the same pin, so a renewal that keeps the key needs no change. Where several pins apply to a host, a key of any of them is enough. A pin applies to a host reached by its name, never by an IP address.

## Install

- `.package(url: "https://github.com/rule-codes/tls", branch: "main")`
- `.product(name: "TLS", package: "tls")`
- `.product(name: "TLS Security", package: "tls")`

## Products

- `TLS` (library)
- `TLS Security` (library)

## Platforms

- macOS 27
- iOS 27
- tvOS 27
- watchOS 27
- visionOS 27

## Interface

### TLS

- `TLS` (enum)
- `TLS.Client` (struct)
- `TLS.Client.Identity` (struct)
- `TLS.Client.Identity.Error` (enum)
- `TLS.Client.Identity.Kind` (enum)
- `TLS.Client.Verification` (enum)
- `TLS.Clock` (enum)
- `TLS.Connection` (struct)
- `TLS.Error` (enum)
- `TLS.Failure` (typealias)
- `TLS.Reader` (struct)
- `TLS.Trust` (struct)
- `TLS.Trust.Error` (enum)
- `TLS.Trust.Key` (struct)
- `TLS.Trust.Pin` (struct)
- `TLS.Trust.Store` (struct)
- `TLS.Writer` (struct)
