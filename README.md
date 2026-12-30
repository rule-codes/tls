# tls

A TLS 1.3 client over the rule-codes standards

Class: composition.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €2,000 a year.

## Install

- `.package(url: "https://github.com/rule-codes/tls", branch: "main")`
- `.product(name: "TLS", package: "tls")`
- `.product(name: "TLS Security", package: "tls")`

Module `Async` here has the same name as the one of vapor/core; to use both, write:

`.product(name: "Async", package: "core", moduleAliases: ["Async": "VaporAsync"])`

Module `Either` here has the same name as the one of pointfreeco/swift-prelude; to use both, write:

`.product(name: "Either", package: "swift-prelude", moduleAliases: ["Either": "PointFreeEither"])`

Module `Path` here has the same name as the one of mxcl/path.swift; to use both, write:

`.product(name: "Path", package: "path.swift", moduleAliases: ["Path": "MXPath"])`

Module `Path` here has the same name as the one of mxcl/swift-sh, and no alias is known to build both into one app.

Module `Storage` here has the same name as the one of supabase/supabase-swift; to use both, write:

`.product(name: "Storage", package: "supabase-swift", moduleAliases: ["Storage": "SupabaseStorage"])`

Module `Tagged` here has the same name as the one of pointfreeco/swift-tagged; to use both, write:

`.product(name: "Tagged", package: "swift-tagged", moduleAliases: ["Tagged": "PointFreeTagged"])`

Module `XML` here has the same name as the one of apple/swift-mmio, and no alias is known to build both into one app.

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
