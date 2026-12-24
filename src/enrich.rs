//! 在线设备附加探查：HTTP/HTTPS 服务指纹、mDNS 反向名称、NetBIOS 设备名。
//!
//! 这些探查只在设备上线事件时异步执行，短超时、不阻塞主扫描周期，
//! 失败静默忽略，结果写入 devices.service_info / devices.hostname。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use rand::random;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// 尝试明文 HTTP 指纹（含群晖 DSM 5000/5001、常见管理口），返回状态/Server/标题摘要。
pub async fn http_fingerprint(ip: IpAddr, open_ports: &[u16]) -> Option<String> {
    const CANDIDATES: [u16; 8] = [80, 8080, 5000, 8000, 8888, 443, 8443, 5001];
    let mut ports: Vec<u16> = CANDIDATES
        .iter()
        .copied()
        .filter(|port| open_ports.contains(port))
        .collect();
    if ports.is_empty() {
        ports = vec![80, 8080, 5000];
    }

    for port in ports {
        let Ok(Ok(mut stream)) = tokio::time::timeout(
            Duration::from_millis(400),
            TcpStream::connect(SocketAddr::new(ip, port)),
        )
        .await
        else {
            continue;
        };
        let request = format!(
            "GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: LAN-Watch/0.1\r\nConnection: close\r\n\r\n"
        );
        match tokio::time::timeout(
            Duration::from_millis(400),
            stream.write_all(request.as_bytes()),
        )
        .await
        {
            Ok(Ok(())) => {}
            _ => continue,
        }
        let mut buf = [0u8; 2048];
        let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(450), stream.read(&mut buf)).await
        else {
            continue;
        };
        if n == 0 {
            continue;
        }
        let text = String::from_utf8_lossy(&buf[..n]);
        let mut parts = Vec::new();
        if let Some(status) = text.lines().next() {
            let status = status.trim();
            if status.starts_with("HTTP/") {
                parts.push(status.chars().take(40).collect());
            }
        }
        for line in text.lines().take(24) {
            if let Some(value) = line
                .strip_prefix("Server:")
                .or_else(|| line.strip_prefix("server:"))
            {
                let value = value.trim();
                if !value.is_empty() {
                    parts.push(format!(
                        "Server: {}",
                        value.chars().take(60).collect::<String>()
                    ));
                }
                break;
            }
        }
        if let Some(start) = text.to_ascii_lowercase().find("<title>")
            && let Some(rest) = text.get(start + 7..)
            && let Some(end) = rest.to_ascii_lowercase().find("</title>")
        {
            let title = rest[..end].trim();
            if !title.is_empty() {
                parts.push(format!(
                    "标题: {}",
                    title.chars().take(60).collect::<String>()
                ));
            }
        }
        if !parts.is_empty() {
            return Some(format!("HTTP:{port} {}", parts.join(" · ")));
        }
    }
    None
}

/// 通过 mDNS（224.0.0.251:5353）反查 IPv4 的 PTR 主机名，弥补局域网无 DNS PTR 记录的不足。
pub async fn mdns_hostname(ip: IpAddr) -> Option<String> {
    let IpAddr::V4(v4) = ip else { return None };
    let socket = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let txid = random::<u16>();
    let packet = build_mdns_ptr_query(v4, txid);
    socket
        .send_to(
            &packet,
            SocketAddr::from((Ipv4Addr::new(224, 0, 0, 251), 5353)),
        )
        .await
        .ok()?;
    let mut buf = [0u8; 1024];
    let (n, src) = tokio::time::timeout(Duration::from_millis(400), socket.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    // 只接受 txid 匹配、QR=1 且源地址为被查询 IP 的应答，
    // 防止任意 UDP 报文（伪造/畸形包）被当作 mDNS 应答解析。
    if n < 12
        || u16::from_be_bytes([buf[0], buf[1]]) != txid
        || u16::from_be_bytes([buf[2], buf[3]]) & 0x8000 == 0
        || src.ip() != IpAddr::V4(v4)
    {
        return None;
    }
    let answers = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut offset = 12;
    // 跳过问题区
    for _ in 0..u16::from_be_bytes([buf[4], buf[5]]) {
        let (_, next) = skip_name(&buf[..n], offset)?;
        offset = next + 4;
    }
    for _ in 0..answers {
        if offset >= n {
            break;
        }
        let (_, next) = skip_name(&buf[..n], offset)?;
        offset = next;
        if offset + 10 > n {
            break;
        }
        let qtype = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
        let rdlen = u16::from_be_bytes([buf[offset + 8], buf[offset + 9]]) as usize;
        offset += 10;
        // rdlen 由报文声明，必须先确认落在缓冲区内再切片，否则 &data[..limit] 越界 panic。
        if qtype == 12
            && offset < n
            && rdlen <= n - offset
            && let Some(name) = read_name(&buf[..n], offset, offset + rdlen)
        {
            let cleaned = name.trim_end_matches('.');
            if !cleaned.is_empty() && cleaned.len() <= 128 {
                return Some(cleaned.to_string());
            }
        }
        offset += rdlen;
    }
    None
}

fn build_mdns_ptr_query(v4: Ipv4Addr, txid: u16) -> Vec<u8> {
    let mut packet = Vec::with_capacity(64);
    packet.extend_from_slice(&txid.to_be_bytes());
    packet.extend_from_slice(&[0x00, 0x00]); // flags: standard query
    packet.extend_from_slice(&[0x00, 0x01]); // QDCOUNT
    packet.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // ANCOUNT / NSCOUNT / ARCOUNT
    for octet in v4.octets().iter().rev() {
        packet.push(1);
        packet.push(*octet);
    }
    packet.extend_from_slice(b"\x07in-addr\x04arpa\x01a\x00");
    packet.extend_from_slice(&[0x00, 0x0c]); // QTYPE PTR
    packet.extend_from_slice(&[0x00, 0x01]); // QCLASS IN
    packet
}

/// NetBIOS 节点状态查询（UDP 137），主要对 Windows / Samba 主机有效。
pub async fn nbns_hostname(ip: IpAddr) -> Option<String> {
    let IpAddr::V4(_) = ip else { return None };
    let socket = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let txid = random::<u16>();
    let mut packet = Vec::with_capacity(50);
    packet.extend_from_slice(&txid.to_be_bytes());
    packet.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
    // "*SMBSERVER" 的 NetBIOS 一级编码
    let name = b"*SMBSERVER      ";
    for byte in name {
        packet.push(((byte >> 4) & 0x0f) + b'A');
        packet.push((byte & 0x0f) + b'A');
    }
    packet.extend_from_slice(&[0x00, 0x21, 0x00, 0x01]); // NBSTAT, IN
    socket
        .send_to(&packet, SocketAddr::new(ip, 137))
        .await
        .ok()?;
    let mut buf = [0u8; 1024];
    let (n, src) = tokio::time::timeout(Duration::from_millis(400), socket.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    // 只接受 txid 匹配且源地址为被查询 IP 的应答，防止伪造设备名。
    if n < 63 || u16::from_be_bytes([buf[0], buf[1]]) != txid || src.ip() != ip {
        return None;
    }
    let count = buf[62] as usize;
    if count == 0 || 63 + count * 18 > n {
        return None;
    }
    for i in 0..count {
        let start = 63 + i * 18;
        let raw = &buf[start..start + 15];
        if raw.iter().all(|c| *c >= 0x20 && *c <= 0x7e) {
            let text = String::from_utf8_lossy(raw).trim().to_string();
            if !text.is_empty() && !text.starts_with('*') {
                return Some(text);
            }
        }
    }
    None
}

fn skip_name(data: &[u8], offset: usize) -> Option<(String, usize)> {
    skip_name_at(data, offset, 0)
}

/// 解析 DNS 名称（含压缩指针）。递归深度设上限：恶意/畸形报文可构造
/// 自指针或 A→B→A 环，无界递归会栈溢出并直接 abort 整个进程。
fn skip_name_at(data: &[u8], mut offset: usize, depth: u32) -> Option<(String, usize)> {
    const MAX_DEPTH: u32 = 32;
    const MAX_NAME_LEN: usize = 255;
    if depth > MAX_DEPTH {
        return None;
    }
    let mut labels = Vec::new();
    let mut total = 0usize;
    loop {
        if offset >= data.len() {
            return None;
        }
        let len = data[offset];
        if len & 0xc0 == 0xc0 {
            let ptr = (((len & 0x3f) as usize) << 8) | (*data.get(offset + 1)? as usize);
            let (tail, _) = skip_name_at(data, ptr, depth + 1)?;
            labels.push(tail);
            return Some((labels.join("."), offset + 2));
        }
        if len == 0 {
            return Some((labels.join("."), offset + 1));
        }
        let end = offset + 1 + len as usize;
        if end > data.len() {
            return None;
        }
        total += len as usize + 1;
        if total > MAX_NAME_LEN {
            return None;
        }
        labels.push(String::from_utf8_lossy(&data[offset + 1..end]).to_string());
        offset = end;
    }
}

fn read_name(data: &[u8], offset: usize, limit: usize) -> Option<String> {
    if offset >= limit {
        return None;
    }
    let (name, _) = skip_name(&data[..limit], offset)?;
    Some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mdns_query_builds_reverse_ptr_question() {
        let packet = build_mdns_ptr_query(Ipv4Addr::new(192, 168, 1, 20), 0x1234);
        assert_eq!(&packet[0..2], &[0x12, 0x34]);
        assert_eq!(&packet[12..21], &[1, 20, 1, 1, 1, 168, 1, 192, 7]);
        assert!(packet.ends_with(&[0x00, 0x0c, 0x00, 0x01]));
    }

    #[test]
    fn skip_name_resolves_compression_pointer() {
        // offset 4 处的指针指向 offset 0 的 "hi"
        let data = [2, b'h', b'i', 0, 0xC0, 0x00];
        let (name, next) = skip_name(&data, 4).unwrap();
        assert_eq!(name, "hi");
        assert_eq!(next, 6);
    }

    #[test]
    fn skip_name_rejects_self_referencing_pointer() {
        // 自指针（C0 00 指向自身）必须返回 None，而不是无限递归栈溢出
        let data = [0xC0, 0x00];
        assert!(skip_name(&data, 0).is_none());
    }

    #[test]
    fn skip_name_rejects_pointer_loop() {
        // A→B→A 环：offset 0 指向 2，offset 2 指向 0
        let data = [0xC0, 0x02, 0xC0, 0x00];
        assert!(skip_name(&data, 0).is_none());
    }

    #[test]
    fn skip_name_rejects_truncated_label() {
        // 标签长度超出报文剩余部分
        let data = [5, b'a', b'b'];
        assert!(skip_name(&data, 0).is_none());
    }

    #[test]
    fn skip_name_rejects_oversized_name() {
        // 超过 255 字节上限的畸形域名
        let mut data = Vec::new();
        for _ in 0..40 {
            data.push(8);
            data.extend_from_slice(b"abcdefgh");
        }
        data.push(0);
        assert!(skip_name(&data, 0).is_none());
    }
}
