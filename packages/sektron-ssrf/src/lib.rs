#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! Zero-dependency, fail-closed IP address classification for SSRF boundaries.
//!
//! Covers IANA special-purpose registries for IPv4 and IPv6, including ranges
//! commonly missed by naive filters: NAT64 local-use (`64:ff9b:1::/48`),
//! Teredo (`2001::/32`), ORCHIDv2 (`2001:20::/28`), deprecated 6to4 relay
//! anycast (`192.88.99.0/24`), and IPv4-mapped IPv6 (`::ffff:0:0/96`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Classification of an IP address under fail-closed SSRF boundary rules.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum IpClass {
    /// Globally routable public unicast address.
    Public,
    /// Unspecified / "this network" (`0.0.0.0/8`, `::/128`).
    Unspecified,
    /// Loopback (`127.0.0.0/8`, `::1/128`).
    Loopback,
    /// RFC 1918 private IPv4 (`10/8`, `172.16/12`, `192.168/16`).
    PrivateRfc1918,
    /// RFC 6598 Shared Address Space / CGNAT (`100.64.0.0/10`).
    SharedCgnat,
    /// Link-local (`169.254.0.0/16` including cloud metadata, `fe80::/10`).
    LinkLocal,
    /// IETF protocol assignments (`192.0.0.0/24`, `2001::/23`).
    IetfProtocol,
    /// Documentation prefixes (`192.0.2/24`, `198.51.100/24`, `203.0.113/24`, `2001:db8::/32`, `3fff::/20`).
    Documentation,
    /// Benchmarking prefixes (`198.18.0.0/15`, `2001:2::/48`).
    Benchmarking,
    /// Deprecated IPv4 6to4 relay anycast (`192.88.99.0/24`, RFC 7526).
    SixToFourRelayAnycast,
    /// IPv6 6to4 tunneling (`2002::/16`, RFC 3056).
    SixToFour,
    /// Multicast (`224.0.0.0/4`, `ff00::/8`).
    Multicast,
    /// IPv4-mapped IPv6 (`::ffff:0:0/96`) — rejected fail-closed so callers canonicalize first.
    Ipv4Mapped,
    /// IPv4-translated IPv6 (`::ffff:0:0:0/96`, RFC 2765).
    Ipv4Translated,
    /// NAT64 well-known prefix (`64:ff9b::/96`, RFC 6052).
    Nat64WellKnown,
    /// NAT64 local-use prefix (`64:ff9b:1::/48`, RFC 8215).
    Nat64LocalUse,
    /// Discard-only prefix (`100::/64`, RFC 6666).
    DiscardOnly,
    /// Teredo tunneling (`2001::/32`, RFC 4380).
    Teredo,
    /// Deprecated ORCHID (`2001:10::/28`, RFC 4843).
    OrchidDeprecated,
    /// ORCHIDv2 cryptographic identifiers (`2001:20::/28`, RFC 7343).
    OrchidV2,
    /// IPv6 Unique Local Address (`fc00::/7`, RFC 4193).
    UniqueLocal,
    /// Deprecated IPv6 Site-Local (`fec0::/10`, RFC 3879).
    SiteLocalDeprecated,
    /// Reserved, future-use, broadcast (`240.0.0.0/4`), or outside IPv6 `2000::/3`.
    Reserved,
}

impl IpClass {
    /// Returns `true` if and only if this class represents a globally routable public address.
    #[inline]
    pub const fn is_public(self) -> bool {
        matches!(self, Self::Public)
    }
}

/// Returns `true` if and only if `ip` is classified as [`IpClass::Public`].
#[inline]
pub const fn is_public(ip: IpAddr) -> bool {
    classify(ip).is_public()
}

/// Classifies an [`IpAddr`] fail-closed across IANA IPv4 and IPv6 registries.
#[inline]
pub const fn classify(ip: IpAddr) -> IpClass {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

/// Classifies an [`Ipv4Addr`] fail-closed.
pub const fn classify_v4(ip: Ipv4Addr) -> IpClass {
    let [a, b, c, _d] = ip.octets();
    match (a, b, c) {
        (0, _, _) => IpClass::Unspecified,
        (10, _, _) => IpClass::PrivateRfc1918,
        (100, 64..=127, _) => IpClass::SharedCgnat,
        (127, _, _) => IpClass::Loopback,
        (169, 254, _) => IpClass::LinkLocal,
        (172, 16..=31, _) => IpClass::PrivateRfc1918,
        (192, 0, 0) => IpClass::IetfProtocol,
        (192, 0, 2) => IpClass::Documentation,
        (192, 88, 99) => IpClass::SixToFourRelayAnycast,
        (192, 168, _) => IpClass::PrivateRfc1918,
        (198, 18..=19, _) => IpClass::Benchmarking,
        (198, 51, 100) => IpClass::Documentation,
        (203, 0, 113) => IpClass::Documentation,
        (224..=239, _, _) => IpClass::Multicast,
        (240..=255, _, _) => IpClass::Reserved,
        _ => IpClass::Public,
    }
}

/// Classifies an [`Ipv6Addr`] fail-closed.
pub const fn classify_v6(ip: Ipv6Addr) -> IpClass {
    let s = ip.segments();
    if s[0] == 0
        && s[1] == 0
        && s[2] == 0
        && s[3] == 0
        && s[4] == 0
        && s[5] == 0
        && s[6] == 0
        && s[7] == 0
    {
        return IpClass::Unspecified;
    }
    if s[0] == 0
        && s[1] == 0
        && s[2] == 0
        && s[3] == 0
        && s[4] == 0
        && s[5] == 0
        && s[6] == 0
        && s[7] == 1
    {
        return IpClass::Loopback;
    }
    // ::ffff:0:0/96 (IPv4-mapped IPv6)
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0xffff {
        return IpClass::Ipv4Mapped;
    }
    // ::ffff:0:0:0/96 (IPv4-translated IPv6)
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0 {
        return IpClass::Ipv4Translated;
    }
    // 64:ff9b::/96 (NAT64 well-known)
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        return IpClass::Nat64WellKnown;
    }
    // 64:ff9b:1::/48 (NAT64 local-use, RFC 8215)
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001 {
        return IpClass::Nat64LocalUse;
    }
    // 100::/64 (Discard-only, RFC 6666)
    if s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
        return IpClass::DiscardOnly;
    }
    // Specific sub-ranges within 2001::/23 checked before the parent IETF range
    if s[0] == 0x2001 && s[1] == 0x0000 {
        return IpClass::Teredo;
    }
    if s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0x0000 {
        return IpClass::Benchmarking;
    }
    if s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0010 {
        return IpClass::OrchidDeprecated;
    }
    if s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0020 {
        return IpClass::OrchidV2;
    }
    if s[0] == 0x2001 && (s[1] & 0xfe00) == 0x0000 {
        return IpClass::IetfProtocol;
    }
    // 2001:db8::/32 (Documentation, RFC 3849)
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return IpClass::Documentation;
    }
    // 2002::/16 (6to4, RFC 3056)
    if s[0] == 0x2002 {
        return IpClass::SixToFour;
    }
    // 3fff::/20 (Documentation, RFC 9637)
    if s[0] == 0x3fff && (s[1] & 0xf000) == 0x0000 {
        return IpClass::Documentation;
    }
    // fc00::/7 (Unique Local)
    if (s[0] & 0xfe00) == 0xfc00 {
        return IpClass::UniqueLocal;
    }
    // fe80::/10 (Link-Local)
    if (s[0] & 0xffc0) == 0xfe80 {
        return IpClass::LinkLocal;
    }
    // fec0::/10 (Site-Local, deprecated)
    if (s[0] & 0xffc0) == 0xfec0 {
        return IpClass::SiteLocalDeprecated;
    }
    // ff00::/8 (Multicast)
    if (s[0] & 0xff00) == 0xff00 {
        return IpClass::Multicast;
    }
    // Fail-closed: only IANA Global Unicast (2000::/3) is potentially public.
    if (s[0] & 0xe000) != 0x2000 {
        return IpClass::Reserved;
    }
    IpClass::Public
}
