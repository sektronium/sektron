# `sektron-ssrf`

Zero-dependency, `#![forbid(unsafe_code)]` Rust IP classifier for SSRF boundary enforcement.

## Usage

```rust
use std::net::IpAddr;
use sektron_ssrf::{classify, is_public, IpClass};

let metadata: IpAddr = "169.254.169.254".parse().unwrap();
assert!(!is_public(metadata));
assert_eq!(classify(metadata), IpClass::LinkLocal);

let nat64_local: IpAddr = "64:ff9b:1::10.0.0.1".parse().unwrap();
assert!(!is_public(nat64_local));
assert_eq!(classify(nat64_local), IpClass::Nat64LocalUse);

let cloudflare: IpAddr = "1.1.1.1".parse().unwrap();
assert!(is_public(cloudflare));
```

## Resolve → Classify (hostname path)

`classify` takes a parsed `IpAddr`, not a hostname. For a hostname, resolve
first, then classify **every** resolved address, and allow the connection only
if all of them classify as public:

```rust
use std::net::ToSocketAddrs;
use sektron_ssrf::is_public;

fn host_is_public(host: &str, port: u16) -> std::io::Result<bool> {
    let mut any = false;
    for addr in (host, port).to_socket_addrs()? {
        any = true;
        if !is_public(addr.ip()) {
            return Ok(false); // fail closed on the first non-public address
        }
    }
    Ok(any) // no addresses resolved -> not public (fail closed)
}
```

Rules for the stitching:

* Resolve with the same resolver the connection will use, and classify the
  exact socket address at connect time — not a hostname, not a cached answer.
* Re-check on every redirect: a redirect to a new host is a new
  resolve → classify.
* A hostname that resolves to a mix of public and non-public addresses is
  not public. One non-public answer vetoes the host.
* Resolving alone does not close DNS-rebinding TOCTOU (see Honest Limits):
  the address classified must be the address connected to.

## Covered Ranges

* **IPv4:** `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10` (CGNAT), `127.0.0.0/8`, `169.254.0.0/16` (link-local / cloud metadata), `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24` (6to4 relay anycast), `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`.
* **IPv6:** `::/128`, `::1/128`, `::ffff:0:0/96` (IPv4-mapped, fail-closed), `::ffff:0:0:0/96` (IPv4-translated), `64:ff9b::/96` (NAT64 well-known), `64:ff9b:1::/48` (NAT64 local-use), `100::/64` (discard-only), `2001::/32` (Teredo), `2001:2::/48` (benchmarking), `2001:10::/28` (ORCHID), `2001:20::/28` (ORCHIDv2), `2001::/23` (IETF protocol assignments), `2001:db8::/32` & `3fff::/20` (documentation), `2002::/16` (6to4), `fc00::/7` (ULA), `fe80::/10` (link-local), `fec0::/10` (site-local), `ff00::/8` (multicast), and any space outside Global Unicast (`2000::/3`).

## Honest Limits
This crate classifies a parsed `IpAddr` only. It does **not** resolve DNS (cannot close DNS-rebinding TOCTOU alone), parse URLs, or inspect HTTP redirects. Resolve hostnames first and classify the exact socket address connected to.
