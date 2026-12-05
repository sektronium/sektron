use sektron_ssrf::{classify, is_public, IpClass};
use std::net::IpAddr;

#[test]
fn blocks_exotic_iana_ssrf_ranges() {
    let cases = [
        ("64:ff9b:1::10.0.0.1", IpClass::Nat64LocalUse),
        ("64:ff9b::127.0.0.1", IpClass::Nat64WellKnown),
        ("2001::1", IpClass::Teredo),
        ("2001:20::1", IpClass::OrchidV2),
        ("2001:10::1", IpClass::OrchidDeprecated),
        ("192.88.99.1", IpClass::SixToFourRelayAnycast),
        ("2002:7f00:1::1", IpClass::SixToFour),
        ("::ffff:127.0.0.1", IpClass::Ipv4Mapped),
        ("::ffff:0:127.0.0.1", IpClass::Ipv4Translated),
        ("100::1", IpClass::DiscardOnly),
        ("3fff::1", IpClass::Documentation),
    ];
    for (addr, expected) in cases {
        let ip: IpAddr = addr.parse().unwrap();
        assert_eq!(classify(ip), expected, "wrong class for {addr}");
        assert!(!is_public(ip), "{addr} must NOT be public");
    }
}

#[test]
fn blocks_standard_private_loopback_metadata_and_reserved_ranges() {
    let cases = [
        ("0.0.0.0", IpClass::Unspecified),
        ("10.0.0.1", IpClass::PrivateRfc1918),
        ("100.64.0.1", IpClass::SharedCgnat),
        ("127.0.0.1", IpClass::Loopback),
        ("169.254.169.254", IpClass::LinkLocal),
        ("172.16.0.1", IpClass::PrivateRfc1918),
        ("172.31.255.255", IpClass::PrivateRfc1918),
        ("100.127.255.255", IpClass::SharedCgnat),
        ("198.19.255.255", IpClass::Benchmarking),
        // IANA marks these four anycast addresses globally reachable, but the
        // crate deliberately denies the whole parent range (192.0.0.0/24 and
        // 2001::/23) fail-closed. See docs/LIMITS.md (W7-4).
        ("192.0.0.9", IpClass::IetfProtocol),
        ("192.0.0.10", IpClass::IetfProtocol),
        ("192.0.0.1", IpClass::IetfProtocol),
        ("192.0.2.1", IpClass::Documentation),
        ("192.168.1.1", IpClass::PrivateRfc1918),
        ("198.18.0.1", IpClass::Benchmarking),
        ("198.51.100.1", IpClass::Documentation),
        ("203.0.113.1", IpClass::Documentation),
        ("224.0.0.1", IpClass::Multicast),
        ("240.0.0.1", IpClass::Reserved),
        ("255.255.255.255", IpClass::Reserved),
        ("::", IpClass::Unspecified),
        ("::1", IpClass::Loopback),
        ("2001:2::1", IpClass::Benchmarking),
        ("2001:2:1::1", IpClass::IetfProtocol),
        ("2001:1::1", IpClass::IetfProtocol),
        ("2001:4:112::1", IpClass::IetfProtocol),
        ("64:ff9b:2::1", IpClass::Reserved),
        ("2001:100::1", IpClass::IetfProtocol),
        ("2001:db8::1", IpClass::Documentation),
        ("fc00::1", IpClass::UniqueLocal),
        ("fd12:3456::1", IpClass::UniqueLocal),
        ("fe80::1", IpClass::LinkLocal),
        ("fec0::1", IpClass::SiteLocalDeprecated),
        ("ff02::1", IpClass::Multicast),
        ("4000::1", IpClass::Reserved),
    ];
    for (addr, expected) in cases {
        let ip: IpAddr = addr.parse().unwrap();
        assert_eq!(classify(ip), expected, "wrong class for {addr}");
        assert!(!is_public(ip), "{addr} must NOT be public");
    }
}

#[test]
fn allows_genuine_public_ipv4_and_ipv6_controls() {
    let public_controls = [
        "1.1.1.1",
        "8.8.8.8",
        "93.184.216.34",
        "100.63.255.255",
        "100.128.0.1",
        "172.15.255.255",
        "172.32.0.1",
        "2606:4700:4700::1111",
        "2001:4860:4860::8888",
        "2620:fe::fe",
    ];
    for addr in public_controls {
        let ip: IpAddr = addr.parse().unwrap();
        assert_eq!(classify(ip), IpClass::Public, "{addr} should be Public");
        assert!(is_public(ip), "{addr} must be allowed as public");
    }
}
