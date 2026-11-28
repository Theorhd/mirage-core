//! End-to-end integration tests for `route-rules.conf` enforcement across
//! direct VLESS TCP/UDP, Mux.Cool/XUDP Full-Cone NAT, anti-SSRF precedence,
//! and `SharedRuntime` hot-reload.

use core::time::Duration;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use mirage_core::crypto::{
    derive_reality_auth_key, encrypt_reality_session_id, RealityToken, ShortId, StaticPrivateKey,
    Tls13RecordCipher, Tls13Secret, TranscriptHash,
};
use mirage_core::mux::{
    decode_mux_frame, encode_mux_frame, MuxFrame, MuxNetwork, MuxStatus, MuxTarget,
};
use mirage_core::routing::RouteTable;
use mirage_core::tls_parser::Tls13CipherSuiteId;
use mirage_core::vless::{decode_udp_packet, encode_udp_packet, VlessAddress, VlessUuid};
use miraged::config::{Config, RealityConfig, VlessConfig};
use miraged::metrics::Metrics;
use miraged::proxy::{self, SharedRuntime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;
use x25519_dalek::{PublicKey as X25519Pub, StaticSecret as X25519Sec};
use zeroize::Zeroizing;

fn build_mock_dest_flight(suite: u16) -> Vec<u8> {
    let mut sh_ext = Vec::new();
    sh_ext.extend_from_slice(&0x002bu16.to_be_bytes());
    sh_ext.extend_from_slice(&2u16.to_be_bytes());
    sh_ext.extend_from_slice(&0x0304u16.to_be_bytes());
    sh_ext.extend_from_slice(&0x0033u16.to_be_bytes());
    sh_ext.extend_from_slice(&36u16.to_be_bytes());
    sh_ext.extend_from_slice(&0x001du16.to_be_bytes());
    sh_ext.extend_from_slice(&32u16.to_be_bytes());
    sh_ext.extend([0xDEu8; 32]);

    let mut sh_body = Vec::new();
    sh_body.extend_from_slice(&0x0303u16.to_be_bytes());
    sh_body.extend([0xABu8; 32]);
    sh_body.push(32);
    sh_body.extend([0xCDu8; 32]);
    sh_body.extend_from_slice(&suite.to_be_bytes());
    sh_body.push(0);
    sh_body.extend_from_slice(&(sh_ext.len() as u16).to_be_bytes());
    sh_body.extend_from_slice(&sh_ext);

    let sh_len_bytes = (sh_body.len() as u32).to_be_bytes();
    let mut sh_hs = Vec::new();
    sh_hs.push(0x02);
    if let Some(tail) = sh_len_bytes.get(1..4) {
        sh_hs.extend_from_slice(tail);
    }
    sh_hs.extend_from_slice(&sh_body);

    let mut wire = Vec::new();
    wire.extend_from_slice(&[0x16, 0x03, 0x03]);
    wire.extend_from_slice(&(sh_hs.len() as u16).to_be_bytes());
    wire.extend_from_slice(&sh_hs);
    wire.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);

    for len in [80usize, 1180, 128, 96] {
        let payload_len = len.saturating_sub(5);
        wire.extend_from_slice(&[0x17, 0x03, 0x03]);
        wire.extend_from_slice(&(payload_len as u16).to_be_bytes());
        wire.extend(core::iter::repeat_n(0xEE, payload_len));
    }
    wire
}

async fn spawn_mock_tls13_dest() -> Option<(SocketAddr, oneshot::Sender<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await.ok()?;
    let addr = listener.local_addr().ok()?;
    let (tx, mut rx) = oneshot::channel::<()>();
    let flight = build_mock_dest_flight(0x1301);

    tokio::spawn(async move {
        loop {
            let accept = tokio::select! {
                _ = &mut rx => break,
                res = listener.accept() => res,
            };
            let Ok((mut sock, _)) = accept else { break };
            let f = flight.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                if let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_secs(1), sock.read(&mut buf)).await
                {
                    if n > 0 {
                        let _ = sock.write_all(&f).await;
                    }
                }
                let _ = sock.shutdown().await;
            });
        }
    });

    Some((addr, tx))
}

async fn read_tls_record(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut hdr = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut hdr))
        .await
        .ok()?
        .ok()?;
    let len = usize::from(u16::from_be_bytes([*hdr.get(3)?, *hdr.get(4)?]));
    let mut rec = Vec::with_capacity(5usize.saturating_add(len));
    rec.extend_from_slice(&hdr);
    rec.resize(5usize.saturating_add(len), 0);
    let body = rec.get_mut(5..)?;
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(body))
        .await
        .ok()?
        .ok()?;
    Some(rec)
}

async fn open_reality_tunnel(
    proxy_addr: SocketAddr,
    server_pub: &[u8; 32],
    short_id: &ShortId,
    sni: &str,
    client_random: [u8; 32],
) -> Option<(TcpStream, Tls13RecordCipher, Tls13RecordCipher)> {
    let client_x25519 = X25519Sec::from([0x42u8; 32]);
    let client_pub = X25519Pub::from(&client_x25519).to_bytes();

    let shared = StaticPrivateKey::from_bytes([0x42u8; 32])
        .diffie_hellman(server_pub)
        .ok()?;
    let auth_key = derive_reality_auth_key(&shared, &client_random).ok()?;

    let mut extensions = Vec::new();
    let host = sni.as_bytes();
    let entry_len = 3usize.saturating_add(host.len());
    let sni_ext_len = 2usize.saturating_add(entry_len);
    extensions.extend_from_slice(&0x0000u16.to_be_bytes());
    extensions.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    extensions.extend_from_slice(&(entry_len as u16).to_be_bytes());
    extensions.push(0x00);
    extensions.extend_from_slice(&(host.len() as u16).to_be_bytes());
    extensions.extend_from_slice(host);

    extensions.extend_from_slice(&0x002bu16.to_be_bytes());
    extensions.extend_from_slice(&3u16.to_be_bytes());
    extensions.push(2);
    extensions.extend_from_slice(&0x0304u16.to_be_bytes());

    extensions.extend_from_slice(&0x0033u16.to_be_bytes());
    extensions.extend_from_slice(&38u16.to_be_bytes());
    extensions.extend_from_slice(&36u16.to_be_bytes());
    extensions.extend_from_slice(&0x001du16.to_be_bytes());
    extensions.extend_from_slice(&32u16.to_be_bytes());
    extensions.extend_from_slice(&client_pub);

    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&client_random);
    body.push(32);
    body.extend([0u8; 32]);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&0x1301u16.to_be_bytes());
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let len_bytes = (body.len() as u32).to_be_bytes();
    let mut ch_hs = Vec::new();
    ch_hs.push(0x01);
    ch_hs.extend_from_slice(len_bytes.get(1..4)?);
    ch_hs.extend_from_slice(&body);

    let now_u32 =
        u32::try_from(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()?;
    let token = RealityToken {
        client_version: [1, 8, 24],
        padding: 0,
        timestamp_secs: now_u32,
        short_id: short_id.clone(),
    };
    let sealed_sid = encrypt_reality_session_id(&auth_key, &client_random, &token, &ch_hs).ok()?;
    ch_hs.get_mut(39..71)?.copy_from_slice(&sealed_sid);

    let mut ch_wire = Vec::new();
    ch_wire.push(0x16);
    ch_wire.extend_from_slice(&0x0301u16.to_be_bytes());
    ch_wire.extend_from_slice(&(ch_hs.len() as u16).to_be_bytes());
    ch_wire.extend_from_slice(&ch_hs);

    let mut stream = TcpStream::connect(proxy_addr).await.ok()?;
    stream.write_all(&ch_wire).await.ok()?;

    let sh_rec = read_tls_record(&mut stream).await?;
    let sh_hs = sh_rec.get(5..)?;
    let srv_x_slice = sh_hs.get(sh_hs.len().checked_sub(32)?..)?;
    let mut srv_x = [0u8; 32];
    srv_x.copy_from_slice(srv_x_slice);
    let shared_secret = client_x25519.diffie_hellman(&X25519Pub::from(srv_x));

    let _ccs = read_tls_record(&mut stream).await?;

    let suite = Tls13CipherSuiteId::Aes128GcmSha256;
    let mut transcript = TranscriptHash::new(suite);
    transcript.update(&ch_hs);
    transcript.update(sh_hs);

    let early = Tls13Secret::early_secret(suite);
    let hs_secret = early
        .derive_handshake_secret(shared_secret.as_bytes())
        .ok()?;
    let ch_sh_hash = transcript.current_hash();
    let s_hs = hs_secret.derive_secret(b"s hs traffic", &ch_sh_hash).ok()?;
    let c_hs = hs_secret.derive_secret(b"c hs traffic", &ch_sh_hash).ok()?;

    let mut s_hs_cipher = s_hs.into_record_cipher().ok()?;
    let mut c_hs_cipher = c_hs.into_record_cipher().ok()?;

    for _ in 0..4 {
        let rec = read_tls_record(&mut stream).await?;
        let (_, msg) = s_hs_cipher.open_record(&rec).ok()?;
        transcript.update(&msg);
    }

    let sf_hash = transcript.current_hash();
    let master = hs_secret.derive_master_secret().ok()?;
    let s_app = master
        .derive_secret(b"s ap traffic", &sf_hash)
        .ok()?
        .into_record_cipher()
        .ok()?;
    let c_app = master
        .derive_secret(b"c ap traffic", &sf_hash)
        .ok()?
        .into_record_cipher()
        .ok()?;

    let cf_vd = c_hs.compute_finished_verify_data(&sf_hash).ok()?;
    let vd_len_u32 = u32::try_from(cf_vd.len()).ok()?;
    let mut cf_msg = Vec::new();
    cf_msg.push(0x14);
    cf_msg.extend_from_slice(vd_len_u32.to_be_bytes().get(1..4)?);
    cf_msg.extend_from_slice(&cf_vd);
    let cf_rec = c_hs_cipher.seal_record(0x16, &cf_msg, None).ok()?;

    stream
        .write_all(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01])
        .await
        .ok()?;
    stream.write_all(&cf_rec).await.ok()?;

    Some((stream, c_app, s_app))
}

fn build_vless_header(uuid: &VlessUuid, cmd: u8, addr: &VlessAddress, port: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0x00);
    out.extend_from_slice(uuid.as_bytes());
    out.push(0x00); // empty addons
    out.push(cmd);
    if cmd != 0x03 {
        out.extend_from_slice(&port.to_be_bytes());
        match addr {
            VlessAddress::Ipv4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
            }
            VlessAddress::Domain(d) => {
                out.push(0x02);
                out.push(u8::try_from(d.len()).unwrap_or(0));
                out.extend_from_slice(d.as_bytes());
            }
            VlessAddress::Ipv6(v6) => {
                out.push(0x03);
                out.extend_from_slice(&v6.octets());
            }
        }
    }
    out
}

async fn read_next_mux_frame(
    stream: &mut TcpStream,
    s_app: &mut Tls13RecordCipher,
    plain_buf: &mut Vec<u8>,
) -> Option<MuxFrame> {
    loop {
        if let Ok(Some((frame, used))) = decode_mux_frame(plain_buf) {
            plain_buf.drain(..used);
            return Some(frame);
        }
        let rec = read_tls_record(stream).await?;
        let (ct, pt) = s_app.open_record(&rec).ok()?;
        if ct == 0x17 {
            plain_buf.extend_from_slice(&pt);
        } else {
            return None;
        }
    }
}

struct ServerCreds {
    priv_key: StaticPrivateKey,
    short_id: ShortId,
    uuid: VlessUuid,
}

fn build_server_config(
    listen_addr: SocketAddr,
    dest_addr: SocketAddr,
    creds: &ServerCreds,
    allow_private: bool,
    block_quic: bool,
    route_table: Arc<RouteTable>,
) -> Result<Config, &'static str> {
    Config::new(
        listen_addr,
        dest_addr,
        vec!["example.com".to_owned()],
        16 * 1024,
        2000,
        64,
        false,
    )
    .and_then(|c| {
        c.with_reality(RealityConfig::new(
            vec![creds.priv_key.clone()],
            vec![creds.short_id.clone()],
            60,
            256,
            None,
            None,
        )?)?
        .with_vless(
            VlessConfig::new(
                vec![creds.uuid.clone()],
                allow_private,
                false,
                SocketAddr::from((Ipv4Addr::LOCALHOST, 5353)),
                false,
            )?
            .with_block_quic(block_quic)
            .with_route_table(route_table),
        )
    })
    .map_err(|_| "build_server_config")
}

#[tokio::test]
async fn end_to_end_route_rules_enforcement_xudp_and_hot_reload() -> Result<(), &'static str> {
    let server_priv = StaticPrivateKey::from_bytes([0x61u8; 32]);
    let server_pub = server_priv.public_key();
    let short_id = ShortId::from_hex("01234567").map_err(|_| "short id")?;
    let uuid =
        VlessUuid::from_str_hex("11111111-2222-4333-8444-555555555555").map_err(|_| "uuid")?;

    let (dest_addr, dest_stop) = spawn_mock_tls13_dest().await.ok_or("spawn dest")?;

    // Spawn two real local UDP echo servers:
    // - `voip_udp` will be allowed by an explicit `udp:<port> voip` rule even under `default = tcp-only`
    // - `denied_udp` will fall through to `default = tcp-only` and be blocked
    let voip_udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|_| "bind voip udp")?;
    let voip_udp_addr = voip_udp.local_addr().map_err(|_| "voip addr")?;
    tokio::spawn(async move {
        let mut buf = [0u8; 256];
        loop {
            let Ok((n, peer)) = voip_udp.recv_from(&mut buf).await else {
                break;
            };
            if let Some(slice) = buf.get(..n) {
                let mut reply = b"VOIP:".to_vec();
                reply.extend_from_slice(slice);
                let _ = voip_udp.send_to(&reply, peer).await;
            }
        }
    });

    let denied_udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|_| "bind denied udp")?;
    let denied_udp_addr = denied_udp.local_addr().map_err(|_| "denied addr")?;

    // Spawn a local TCP echo server for hot-reload testing.
    let tcp_echo = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| "bind tcp echo")?;
    let tcp_echo_addr = tcp_echo.local_addr().map_err(|_| "tcp echo addr")?;
    tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_echo.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 128];
                if let Ok(n) = s.read(&mut buf).await {
                    if let Some(slice) = buf.get(..n) {
                        let _ = s.write_all(slice).await;
                    }
                }
                let _ = s.shutdown().await;
            });
        }
    });

    // Initial rules:
    // - default = tcp-only (blocks all UDP by default)
    // - voip_udp port explicitly allowed with `voip`
    // - tcp_echo port initially `block` (will be reloaded to `allow` via SharedRuntime::reload)
    // - youtube.com `streaming` (blocks UDP/443 -> quic_blocked)
    let initial_rules_src = format!(
        "default = tcp-only\n\
         domain:youtube.com streaming\n\
         udp:{} voip\n\
         tcp:{} block\n",
        voip_udp_addr.port(),
        tcp_echo_addr.port(),
    );
    let initial_table = Arc::new(RouteTable::parse(&initial_rules_src).map_err(|_| "parse rules")?);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| "bind proxy")?;
    let proxy_addr = listener.local_addr().map_err(|_| "proxy addr")?;

    let creds = ServerCreds {
        priv_key: server_priv,
        short_id: short_id.clone(),
        uuid: uuid.clone(),
    };
    let cfg1 = build_server_config(proxy_addr, dest_addr, &creds, true, true, initial_table)?;
    let runtime = SharedRuntime::new(cfg1).map_err(|_| "runtime")?;
    let metrics = Arc::new(Metrics::new());
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    tokio::spawn({
        let rt = Arc::clone(&runtime);
        let m = Arc::clone(&metrics);
        async move {
            let _ = proxy::run_server_with_reload(listener, rt, m, async {
                let _ = stop_rx.await;
            })
            .await;
        }
    });

    // 1. Direct VLESS UDP to `voip_udp_addr` MUST SUCCEED despite `default = tcp-only` + `block_quic = true`.
    {
        let (mut s, mut c_app, mut s_app) = open_reality_tunnel(
            proxy_addr,
            &server_pub,
            &short_id,
            "example.com",
            [0x11u8; 32],
        )
        .await
        .ok_or("tunnel 1")?;
        let mut req = build_vless_header(
            &uuid,
            0x02,
            &VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
            voip_udp_addr.port(),
        );
        let pkt = encode_udp_packet(b"ping").map_err(|_| "enc udp")?;
        req.extend_from_slice(&pkt);
        let rec = c_app.seal_record(0x17, &req, None).map_err(|_| "seal 1")?;
        s.write_all(&rec).await.map_err(|_| "write 1")?;

        let mut plain = Vec::new();
        let reply = loop {
            let r = read_tls_record(&mut s).await.ok_or("read udp reply")?;
            let (ct, pt) = s_app.open_record(&r).map_err(|_| "open udp reply")?;
            if ct != 0x17 {
                return Err("unexpected ct");
            }
            plain.extend_from_slice(&pt);
            if plain.len() >= 2 {
                if let Some(after_hdr) = plain.get(2..) {
                    if let Ok(Some((payload, _))) = decode_udp_packet(after_hdr) {
                        break payload;
                    }
                }
            }
        };
        assert_eq!(reply, b"VOIP:ping");
    }

    // 2. Direct VLESS UDP to `denied_udp_addr` MUST BE BLOCKED by `default = tcp-only` (`route_blocked` incremented).
    {
        let before_route = metrics.route_blocked();
        let (mut s, mut c_app, _) = open_reality_tunnel(
            proxy_addr,
            &server_pub,
            &short_id,
            "example.com",
            [0x12u8; 32],
        )
        .await
        .ok_or("tunnel 2")?;
        let req = build_vless_header(
            &uuid,
            0x02,
            &VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
            denied_udp_addr.port(),
        );
        let rec = c_app.seal_record(0x17, &req, None).map_err(|_| "seal 2")?;
        s.write_all(&rec).await.map_err(|_| "write 2")?;

        let mut probe = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut probe))
            .await
            .map_err(|_| "timeout denied udp")?
            .map_err(|_| "read denied udp")?;
        assert_eq!(n, 0, "expected denied VLESS UDP session to close");
        assert!(metrics.route_blocked() > before_route);
    }

    // 3. Mux/XUDP tunnel:
    //    - Streaming UDP/443 to youtube.com is blocked pre-DNS (`quic_blocked` incremented)
    //    - VoIP XUDP to `voip_udp_addr` succeeds round-trip
    {
        let before_quic = metrics.quic_blocked();
        let (mut s, mut c_app, mut s_app) = open_reality_tunnel(
            proxy_addr,
            &server_pub,
            &short_id,
            "example.com",
            [0x13u8; 32],
        )
        .await
        .ok_or("tunnel 3")?;
        let mut wire = build_vless_header(&uuid, 0x03, &VlessAddress::Ipv4(Ipv4Addr::LOCALHOST), 0);
        let yt_frame = MuxFrame {
            id: 1,
            status: MuxStatus::New,
            opt_data: true,
            opt_error: false,
            target: Some(MuxTarget {
                network: MuxNetwork::Udp,
                port: 443,
                address: VlessAddress::Domain("rr1.youtube.com".to_owned()),
            }),
            global_id: Some([1u8; 8]),
            payload: Zeroizing::new(b"quic-init".to_vec()),
        };
        let voip_frame = MuxFrame {
            id: 2,
            status: MuxStatus::New,
            opt_data: true,
            opt_error: false,
            target: Some(MuxTarget {
                network: MuxNetwork::Udp,
                port: voip_udp_addr.port(),
                address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
            }),
            global_id: Some([2u8; 8]),
            payload: Zeroizing::new(b"xudp-hi".to_vec()),
        };
        wire.extend_from_slice(&encode_mux_frame(&yt_frame).map_err(|_| "enc yt")?);
        wire.extend_from_slice(&encode_mux_frame(&voip_frame).map_err(|_| "enc voip")?);
        let rec = c_app.seal_record(0x17, &wire, None).map_err(|_| "seal 3")?;
        s.write_all(&rec).await.map_err(|_| "write 3")?;

        let mut plain = Vec::new();
        // Skip 2-byte VLESS response header first.
        while plain.len() < 2 {
            let r = read_tls_record(&mut s).await.ok_or("read mux hdr")?;
            let (_, pt) = s_app.open_record(&r).map_err(|_| "open mux hdr")?;
            plain.extend_from_slice(&pt);
        }
        plain.drain(..2);

        let reply_frame = read_next_mux_frame(&mut s, &mut s_app, &mut plain)
            .await
            .ok_or("read voip mux reply")?;
        assert_eq!(reply_frame.id, 2);
        assert_eq!(reply_frame.payload.as_slice(), b"VOIP:xudp-hi");
        assert!(metrics.quic_blocked() > before_quic);
    }

    // 4. Hot-reload via `SharedRuntime::reload`:
    //    First verify `tcp_echo_addr` is blocked by `tcp:<port> block`,
    //    then reload rules to `tcp:<port> allow` and verify TCP succeeds!
    {
        let before_route = metrics.route_blocked();
        let (mut s, mut c_app, _) = open_reality_tunnel(
            proxy_addr,
            &server_pub,
            &short_id,
            "example.com",
            [0x14u8; 32],
        )
        .await
        .ok_or("tunnel 4a")?;
        let req = build_vless_header(
            &uuid,
            0x01,
            &VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
            tcp_echo_addr.port(),
        );
        let rec = c_app.seal_record(0x17, &req, None).map_err(|_| "seal 4a")?;
        s.write_all(&rec).await.map_err(|_| "write 4a")?;
        let mut probe = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut probe))
            .await
            .map_err(|_| "timeout 4a")?
            .map_err(|_| "read 4a")?;
        assert_eq!(n, 0, "expected blocked TCP port to close");
        assert!(metrics.route_blocked() > before_route);

        // Reload rules to allow `tcp_echo_addr`.
        let reloaded_rules = Arc::new(
            RouteTable::parse(&format!("tcp:{} allow\n", tcp_echo_addr.port()))
                .map_err(|_| "parse reloaded")?,
        );
        let cfg2 = build_server_config(proxy_addr, dest_addr, &creds, true, true, reloaded_rules)?;
        runtime.reload(cfg2).map_err(|_| "reload runtime")?;

        let (mut s2, mut c_app2, mut s_app2) = open_reality_tunnel(
            proxy_addr,
            &server_pub,
            &short_id,
            "example.com",
            [0x15u8; 32],
        )
        .await
        .ok_or("tunnel 4b")?;
        let mut req2 = build_vless_header(
            &uuid,
            0x01,
            &VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
            tcp_echo_addr.port(),
        );
        req2.extend_from_slice(b"reloaded-ok");
        let rec2 = c_app2
            .seal_record(0x17, &req2, None)
            .map_err(|_| "seal 4b")?;
        s2.write_all(&rec2).await.map_err(|_| "write 4b")?;

        let mut plain = Vec::new();
        let expected_len = 2usize.saturating_add(b"reloaded-ok".len());
        while plain.len() < expected_len {
            let r = read_tls_record(&mut s2).await.ok_or("read 4b")?;
            let (_, pt) = s_app2.open_record(&r).map_err(|_| "open 4b")?;
            plain.extend_from_slice(&pt);
        }
        assert_eq!(plain.get(2..), Some(b"reloaded-ok".as_slice()));
    }

    let _ = stop_tx.send(());
    let _ = dest_stop.send(());
    Ok(())
}

#[test]
fn cli_export_rules_and_check_validate_route_rules() -> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_miraged");
    let base = std::env::temp_dir().join(format!(
        "miraged-cli-route-rules-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base)?;

    let rules_path = base.join("route-rules.conf");
    std::fs::write(
        &rules_path,
        "default = inherit\n\
         domain:youtube.com streaming\n\
         domain:whatsapp.net voip\n\
         exact:bank.example.com direct\n",
    )?;

    // 1. `export-rules --format clash --fallback-block-quic`
    let clash_out = Command::new(bin)
        .args(["export-rules", "--format", "clash", "--rules"])
        .arg(&rules_path)
        .arg("--fallback-block-quic")
        .output()?;
    assert!(
        clash_out.status.success(),
        "clash export failed: {:?}",
        clash_out.status
    );
    let clash_str = String::from_utf8(clash_out.stdout)?;
    assert_eq!(
        clash_str,
        concat!(
            "  - AND,((DOMAIN-SUFFIX,youtube.com),(NETWORK,UDP),(DST-PORT,443)),REJECT\n",
            "  - DOMAIN-SUFFIX,youtube.com,PROXY\n",
            "  - DOMAIN-SUFFIX,whatsapp.net,PROXY\n",
            "  - DOMAIN,bank.example.com,DIRECT\n",
            "  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT\n",
            "  - MATCH,PROXY\n",
        )
    );

    // 2. `export-rules --format shadowrocket` (without --fallback-block-quic -> inherit = allow)
    let sr_out = Command::new(bin)
        .args(["export-rules", "--format", "shadowrocket", "--rules"])
        .arg(&rules_path)
        .output()?;
    assert!(sr_out.status.success(), "shadowrocket export failed");
    let sr_str = String::from_utf8(sr_out.stdout)?;
    assert!(sr_str.starts_with("[Rule]\n"));
    assert!(sr_str.contains("DOMAIN-SUFFIX,whatsapp.net,PROXY\n"));
    assert!(sr_str.contains("DOMAIN,bank.example.com,DIRECT\n"));
    assert!(sr_str.ends_with("FINAL,PROXY\n"));
    assert!(!sr_str.contains("AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT"));

    // 3. `--check --config` validates referenced `route-rules.conf`
    let cfg_path = base.join("config.toml");
    std::fs::write(
        &cfg_path,
        r#"
listen_addr = "127.0.0.1:8443"
dest_addr = "127.0.0.1:9443"
server_names = ["example.com"]

[reality]
private_keys = ["1111111111111111111111111111111111111111111111111111111111111111"]
short_ids = ["0123abcd"]

[vless]
uuids = ["11111111-1111-4111-8111-111111111111"]
route_rules = "route-rules.conf"
"#,
    )?;
    let check_ok = Command::new(bin)
        .args(["--check", "--config"])
        .arg(&cfg_path)
        .output()?;
    assert!(check_ok.status.success());

    // 4. Invalid rules file fails both `export-rules` (with sanitized line info) and `--check`.
    std::fs::write(&rules_path, "domain:secret-host.corp bogus\n")?;
    let export_err = Command::new(bin)
        .args(["export-rules", "--format", "clash", "--rules"])
        .arg(&rules_path)
        .output()?;
    assert!(!export_err.status.success());
    let stderr = String::from_utf8(export_err.stderr)?;
    assert!(stderr.contains("line 1"));
    assert!(!stderr.contains("secret-host.corp"));

    let check_err = Command::new(bin)
        .args(["--check", "--config"])
        .arg(&cfg_path)
        .output()?;
    assert!(!check_err.status.success());

    // 5. Invalid format fails cleanly.
    let bad_fmt = Command::new(bin)
        .args(["export-rules", "--format", "unknown", "--rules"])
        .arg(&rules_path)
        .output()?;
    assert!(!bad_fmt.status.success());

    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}
