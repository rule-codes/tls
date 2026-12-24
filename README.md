# tls

A TLS 1.3 client over the rule-codes standards

Class: composition.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €1,000 a year.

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
