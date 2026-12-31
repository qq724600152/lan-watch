//! 最小 DNS NS 记录查询（无第三方依赖的 UDP 报文构造/解析）。
//!
//! 用于在 RDAP 未返回权威 NS 时补充真实生效的 NS 记录：
//! - 依次查询公共解析器 1.1.1.1 / 8.8.8.8（任一成功即返回）；
//! - 报文 ID 校验 + rcode 校验，域名解析带压缩指针与深度/长度上限，
//!   畸形应答只会得到空结果，绝不污染数据。

use rand::random;
use std::net::UdpSocket;
use std::time::Duration;

const NS_TYPE: u16 = 2;
const MAX_RESPONSE: usize = 4096;
const MAX_NAME_JUMPS: usize = 8;

fn encode_qname(host: &str, buf: &mut Vec<u8>) {
    for label in host.trim_end_matches('.').split('.') {
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
}

/// 构造 NS 查询报文。
fn build_query(host: &str, id: u16) -> Vec<u8> {
    let mut packet = Vec::with_capacity(64);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // RD=1, QDCOUNT=1
    encode_qname(host, &mut packet);
    packet.extend_from_slice(&NS_TYPE.to_be_bytes());
    packet.extend_from_slice(&[0, 1]); // IN
    packet
}

/// 从 position 开始解析域名，支持压缩指针；返回 (域名, 下一偏移)。
fn parse_name(packet: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut jumped = 0usize;
    let mut next = None;
    loop {
        if pos >= packet.len() || labels.len() > 32 {
            return None;
        }
        let len = packet[pos] as usize;
        match len & 0xC0 {
            0xC0 => {
                if jumped >= MAX_NAME_JUMPS {
                    return None;
                }
                let pointer =
                    (len & 0x3F) << 8 | packet.get(pos + 1).copied().unwrap_or(0) as usize;
                if next.is_none() {
                    next = Some(pos + 2);
                }
                pos = pointer;
                jumped += 1;
            }
            0x00 => {
                if len == 0 {
                    return next.map_or(Some((labels.join("."), pos + 1)), |n| {
                        Some((labels.join("."), n))
                    });
                }
                if len > 63 || pos + 1 + len > packet.len() {
                    return None;
                }
                let label = std::str::from_utf8(&packet[pos + 1..pos + 1 + len]).ok()?;
                if label
                    .bytes()
                    .any(|b| !b.is_ascii_alphanumeric() && b != b'-' && b != b'_')
                {
                    return None;
                }
                labels.push(label.to_lowercase());
                pos += 1 + len;
            }
            _ => return None,
        }
    }
}

/// 解析应答中的 NS 记录；id/rcode/报文长度任一异常都返回空。
fn parse_ns_response(packet: &[u8], expect_id: u16) -> Vec<String> {
    if packet.len() < 12 {
        return Vec::new();
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if id != expect_id || flags & 0x8000 == 0 || flags & 0x000F != 0 {
        return Vec::new();
    }
    let qd = u16::from_be_bytes([packet[4], packet[5]]);
    let an = u16::from_be_bytes([packet[6], packet[7]]);
    let mut pos = 12;
    for _ in 0..qd {
        let Some((_, next)) = parse_name(packet, pos) else {
            return Vec::new();
        };
        pos = next + 4; // type + class
    }
    let mut names = Vec::new();
    for _ in 0..an.min(64) {
        let Some((_, mut p)) = parse_name(packet, pos) else {
            break;
        };
        if p + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[p], packet[p + 1]]);
        let rdlen = u16::from_be_bytes([packet[p + 8], packet[p + 9]]) as usize;
        p += 10;
        if rtype == NS_TYPE
            && p + rdlen <= packet.len()
            && let Some((name, _)) = parse_name(packet, p)
            && name.contains('.')
        {
            names.push(name);
        }
        pos = p + rdlen;
    }
    names.sort();
    names.dedup();
    names
}

/// 查询域名的 NS 记录；全部解析器失败返回空（不编造）。
pub fn query_nameservers(host: &str) -> Vec<String> {
    let host = host.trim_end_matches('.').to_lowercase();
    if host.is_empty() || !host.contains('.') {
        return Vec::new();
    }
    for server in ["1.1.1.1:53", "8.8.8.8:53"] {
        let id: u16 = random();
        let query = build_query(&host, id);
        let socket = match UdpSocket::bind("0.0.0.0:0") {
            Ok(s) => s,
            Err(_) => continue,
        };
        if socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .is_err()
        {
            continue;
        }
        if socket.send_to(&query, server).is_err() {
            continue;
        }
        let mut buf = vec![0u8; MAX_RESPONSE];
        match socket.recv_from(&mut buf) {
            Ok((len, source)) if source.to_string() == server => {
                let names = parse_ns_response(&buf[..len], id);
                if !names.is_empty() {
                    return names;
                }
            }
            _ => continue,
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_builds_well_formed_ns_packet() {
        let packet = build_query("example.com", 0x1234);
        assert_eq!(&packet[0..2], &[0x12, 0x34]);
        assert_eq!(packet[2], 0x01); // RD
        assert!(packet.ends_with(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 2, 0, 1
        ]));
    }

    #[test]
    fn ns_response_parser_accepts_well_formed_and_rejects_garbage() {
        let mut resp = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        encode_qname("example.com", &mut resp);
        resp.extend_from_slice(&[0, 2, 0, 1]); // question: type NS, IN
        // RR：owner name（压缩指针指向 question 内的 example.com）
        resp.extend_from_slice(&[0xC0, 12]);
        resp.extend_from_slice(&[0, 2, 0, 1]); // type NS, IN
        resp.extend_from_slice(&[0, 0, 0, 60]); // ttl
        resp.extend_from_slice(&[0, 2]); // rdlen = 2
        resp.extend_from_slice(&[0xC0, 12]); // rdata 用压缩指针
        let names = parse_ns_response(&resp, 0x1234);
        assert_eq!(names, vec!["example.com"]);
        // 错误 id / rcode / 截断包
        let mut bad = resp.clone();
        bad[0] = 0xAA;
        assert!(parse_ns_response(&bad, 0x1234).is_empty());
        let mut rcode_err = resp.clone();
        rcode_err[3] = 0x82; // SERVFAIL
        assert!(parse_ns_response(&rcode_err, 0x1234).is_empty());
        assert!(parse_ns_response(&resp[..8], 0x1234).is_empty());
    }

    #[test]
    fn empty_result_for_invalid_host() {
        assert!(query_nameservers("").is_empty());
        assert!(query_nameservers("localhost").is_empty());
    }
}
