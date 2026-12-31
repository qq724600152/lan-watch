//! Linux 同网段主动 ARP 探测（AF_PACKET raw socket）。
//!
//! 与被动读取 `arp -a` / `/proc/net/arp` 不同，主动 ARP 会即时向目标发出 ARP Request：
//! - 即使目标禁用了 ICMP 且没有开放 TCP 端口，也能凭 ARP Reply 获取同网段 MAC；
//! - 默认只用于 MAC 补全，不单独判在线（路由器/虚拟交换机的代理 ARP 可能用关机设备 IP 代答）；
//! - 仅对与本机同二层网段的 IP 发起，并过滤默认网关 MAC。
//!   需要 raw socket 权限（飞牛 FPK 以 root 运行）；权限不足时静默返回空结果并降级为 ICMP/TCP。

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

#[cfg(target_os = "linux")]
use if_addrs::{IfAddr, get_if_addrs};
#[cfg(target_os = "linux")]
use std::net::Ipv4Addr;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
pub async fn active_arp_probe(
    targets: &[IpAddr],
    timeout_ms: u64,
    ignore_macs: HashSet<String>,
) -> HashMap<IpAddr, String> {
    let targets: Vec<Ipv4Addr> = targets
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) => Some(*v4),
            IpAddr::V6(_) => None,
        })
        .collect();
    if targets.is_empty() || timeout_ms == 0 {
        return HashMap::new();
    }
    // 超时在内部钳制为 80~3000ms；外层再加发包 pacing 与兜底余量，
    // 确保 linux_probe 即使异常也不会把扫描主循环永久卡住。
    let wait = Duration::from_millis(timeout_ms.clamp(80, 3_000) + 1_500)
        .saturating_add(Duration::from_micros(targets.len() as u64 * 100));
    match tokio::time::timeout(
        wait,
        tokio::task::spawn_blocking(move || linux_probe(&targets, timeout_ms, &ignore_macs)),
    )
    .await
    {
        Ok(Ok(map)) => map,
        Ok(Err(err)) => {
            tracing::warn!("主动 ARP 探测任务失败: {err}");
            HashMap::new()
        }
        Err(_) => {
            tracing::warn!("主动 ARP 探测超时，本轮跳过");
            HashMap::new()
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub async fn active_arp_probe(
    _targets: &[IpAddr],
    _timeout_ms: u64,
    _ignore_macs: HashSet<String>,
) -> HashMap<IpAddr, String> {
    HashMap::new()
}

/// 取默认网关 MAC，用于过滤网关/虚拟交换机代答的代理 ARP。
#[cfg(target_os = "linux")]
pub fn gateway_mac(passive: &HashMap<IpAddr, String>) -> HashSet<String> {
    let mut out = HashSet::new();
    if let Ok(text) = std::fs::read_to_string("/proc/net/route") {
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 3 || cols[1] != "00000000" {
                continue;
            }
            if let Ok(gw) = u32::from_str_radix(cols[2], 16) {
                let ip = IpAddr::V4(Ipv4Addr::from(gw.to_le_bytes()));
                if let Some(mac) = passive.get(&ip) {
                    out.insert(mac.clone());
                }
            }
            break;
        }
    }
    out
}

#[cfg(not(target_os = "linux"))]
pub fn gateway_mac(_passive: &HashMap<IpAddr, String>) -> HashSet<String> {
    HashSet::new()
}

#[cfg(target_os = "linux")]
struct LocalInterface {
    index: i32,
    ip: Ipv4Addr,
    mask: Ipv4Addr,
    mac: [u8; 6],
}

#[cfg(target_os = "linux")]
fn local_interfaces() -> Vec<LocalInterface> {
    let Ok(addrs) = get_if_addrs() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for iface in addrs {
        if iface.is_loopback() || !iface.is_oper_up() {
            continue;
        }
        let IfAddr::V4(v4) = iface.addr else { continue };
        if v4.netmask == Ipv4Addr::UNSPECIFIED || v4.ip.is_unspecified() {
            continue;
        }
        let cname = std::ffi::CString::new(iface.name.as_str()).ok();
        let index = cname
            .map(|name| unsafe { libc::if_nametoindex(name.as_ptr()) } as i32)
            .unwrap_or(0);
        if index <= 0 {
            continue;
        }
        let Some(mac) = interface_mac(&iface.name) else {
            continue;
        };
        out.push(LocalInterface {
            index,
            ip: v4.ip,
            mask: v4.netmask,
            mac,
        });
    }
    out
}

#[cfg(target_os = "linux")]
fn interface_mac(name: &str) -> Option<[u8; 6]> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return None;
    }
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    let bytes = name.as_bytes();
    if bytes.len() >= req.ifr_name.len() {
        unsafe { libc::close(fd) };
        return None;
    }
    for (slot, byte) in req.ifr_name.iter_mut().zip(bytes) {
        *slot = *byte as libc::c_char;
    }
    // musl 与 glibc 的 Ioctl 宽度不同（c_int / c_ulong），`as _` 按签名自适应。
    let rc = unsafe { libc::ioctl(fd, libc::SIOCGIFHWADDR as _, &mut req) };
    unsafe { libc::close(fd) };
    if rc != 0 {
        return None;
    }
    let raw = unsafe { req.ifr_ifru.ifru_hwaddr.sa_data };
    let mut mac = [0u8; 6];
    for i in 0..6 {
        mac[i] = raw[i] as u8;
    }
    if mac == [0u8; 6] {
        return None;
    }
    Some(mac)
}

#[cfg(target_os = "linux")]
fn htons(value: u16) -> u16 {
    value.to_be()
}

#[cfg(target_os = "linux")]
fn build_arp_request(src_mac: &[u8; 6], src_ip: Ipv4Addr, target_ip: Ipv4Addr) -> [u8; 42] {
    let mut frame = [0u8; 42];
    frame[0..6].copy_from_slice(&[0xff; 6]); // Ethernet 广播
    frame[6..12].copy_from_slice(src_mac);
    frame[12..14].copy_from_slice(&htons(0x0806).to_be_bytes()); // ETH_P_ARP
    frame[14..16].copy_from_slice(&htons(1).to_be_bytes()); // 硬件类型 Ethernet
    frame[16..18].copy_from_slice(&htons(0x0800).to_be_bytes()); // 协议类型 IPv4
    frame[18] = 6; // 硬件地址长度
    frame[19] = 4; // 协议地址长度
    frame[20..22].copy_from_slice(&htons(1).to_be_bytes()); // OP_REQUEST
    frame[22..28].copy_from_slice(src_mac);
    frame[28..32].copy_from_slice(&src_ip.octets());
    frame[38..42].copy_from_slice(&target_ip.octets());
    frame
}

#[cfg(target_os = "linux")]
fn linux_probe(
    targets: &[Ipv4Addr],
    timeout_ms: u64,
    ignore_macs: &HashSet<String>,
) -> HashMap<IpAddr, String> {
    const ETH_P_ARP: u16 = 0x0806;
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, htons(ETH_P_ARP) as i32) };
    if fd < 0 {
        tracing::debug!("主动 ARP 需要 raw socket 权限，已跳过（将使用 ICMP/TCP）");
        return HashMap::new();
    }
    // RAII 守卫：任何提前 return / panic 路径都不会泄漏 raw socket fd。
    struct FdGuard(i32);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            unsafe { libc::close(self.0) };
        }
    }
    let fd = FdGuard(fd);
    let flags = unsafe { libc::fcntl(fd.0, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd.0, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        // 非阻塞设置失败时 recvfrom 会无限期挂起，直接放弃本轮探测。
        tracing::warn!("主动 ARP 设置非阻塞模式失败，跳过本轮探测");
        return HashMap::new();
    }
    // 防 Instant + Duration 溢出 panic（调用方可能传入任意大值）。
    let timeout_ms = timeout_ms.clamp(80, 3_000);

    let interfaces = local_interfaces();
    let mut wanted: HashSet<Ipv4Addr> = HashSet::new();
    for &target in targets {
        // 只向与本机同二层网段的目标发 ARP，避免路由器代答误判。
        if interfaces
            .iter()
            .any(|iface| same_l2(iface.ip, iface.mask, target))
        {
            wanted.insert(target);
        }
    }
    let mut found: HashMap<IpAddr, String> = HashMap::new();
    if wanted.is_empty() {
        return found;
    }

    for &target in &wanted {
        let Some(iface) = interfaces
            .iter()
            .find(|iface| same_l2(iface.ip, iface.mask, target))
        else {
            continue;
        };
        let frame = build_arp_request(&iface.mac, iface.ip, target);
        let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = htons(ETH_P_ARP);
        addr.sll_ifindex = iface.index;
        addr.sll_halen = 6;
        addr.sll_addr[0..6].copy_from_slice(&[0xff; 6]);
        unsafe {
            libc::sendto(
                fd.0,
                frame.as_ptr() as *const libc::c_void,
                frame.len(),
                0,
                &addr as *const libc::sockaddr_ll as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            );
        }
        // 逐帧 pacing：大网段下避免微秒级连发广播帧冲击交换机与低端设备。
        std::thread::sleep(Duration::from_micros(100));
    }

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut buf = [0u8; 2048];
    while Instant::now() < deadline && found.len() < wanted.len() {
        let len = unsafe {
            libc::recvfrom(
                fd.0,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if len < 42 {
            if len < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::Interrupted
                {
                    std::thread::sleep(Duration::from_millis(4));
                    continue;
                }
            }
            break;
        }
        let frame = &buf[..len as usize];
        if u16::from_be_bytes([frame[12], frame[13]]) != ETH_P_ARP
            || frame[14..16] != [0, 1]
            || frame[18] != 6
            || frame[19] != 4
        {
            continue;
        }
        if u16::from_be_bytes([frame[20], frame[21]]) != 2 {
            continue; // 只接受 ARP Reply
        }
        let sender_mac = &frame[22..28];
        if sender_mac == [0, 0, 0, 0, 0, 0] {
            continue;
        }
        let sender_ip = Ipv4Addr::new(frame[28], frame[29], frame[30], frame[31]);
        let target_ip = Ipv4Addr::new(frame[38], frame[39], frame[40], frame[41]);
        if !wanted.contains(&sender_ip) || !interfaces.iter().any(|iface| iface.ip == target_ip) {
            continue;
        }
        let mac = sender_mac
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":");
        if ignore_macs.contains(&mac) {
            continue; // 网关/虚拟交换机代理 ARP，非目标设备真实回复
        }
        found.entry(IpAddr::V4(sender_ip)).or_insert(mac);
    }
    if !found.is_empty() {
        tracing::debug!("主动 ARP 发现 {} 台同网段设备", found.len());
    }
    found
}

#[cfg(target_os = "linux")]
fn same_l2(local: Ipv4Addr, mask: Ipv4Addr, target: Ipv4Addr) -> bool {
    let mask = u32::from(mask);
    (u32::from(local) & mask) == (u32::from(target) & mask)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn arp_request_frame_layout() {
        let frame = build_arp_request(
            &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(192, 168, 1, 20),
        );
        assert_eq!(&frame[0..6], &[0xff; 6]);
        assert_eq!(&frame[12..14], &[0x08, 0x06]);
        assert_eq!(&frame[20..22], &[0, 1]);
        assert_eq!(&frame[28..32], &[192, 168, 1, 10]);
        assert_eq!(&frame[38..42], &[192, 168, 1, 20]);
    }
}
