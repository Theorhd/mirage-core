#![no_main]
#![forbid(unsafe_code)]

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use libfuzzer_sys::fuzz_target;
use mirage_core::egress::TransportProtocol;
use mirage_core::routing::RouteTable;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = core::str::from_utf8(data) {
        if let Ok(table) = RouteTable::parse(s) {
            let v4 = IpAddr::V4(Ipv4Addr::new(142, 250, 74, 46));
            let v6 = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111));
            let _ = table.evaluate_pre_dns(
                Some("rr1.youtube.com"),
                None,
                443,
                TransportProtocol::Udp,
                true,
            );
            let _ = table.evaluate(
                Some("g.whatsapp.net"),
                v4,
                443,
                TransportProtocol::Udp,
                true,
            );
            let _ = table.evaluate(None, v6, 3478, TransportProtocol::Udp, false);
            let _ = table.export_clash_rules(true);
            let _ = table.export_shadowrocket_conf(false);
        }
    }
});
