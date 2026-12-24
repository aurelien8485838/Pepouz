//! Production JNI bridge and host-only loopback regression helper.
#[cfg(not(target_os = "android"))]
use smoltcp::iface::{Config, Interface, SocketSet};
#[cfg(not(target_os = "android"))]
use smoltcp::phy::{Loopback, Medium};
#[cfg(not(target_os = "android"))]
use smoltcp::socket::tcp;
#[cfg(not(target_os = "android"))]
use smoltcp::time::Instant;
#[cfg(not(target_os = "android"))]
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};

/// Test a split DNS length prefix over a real smoltcp TCP connection on an
/// in-memory IP device. Fixed buffers and bounded polling, no external traffic.
#[cfg(not(target_os = "android"))]
pub fn exercise(ip: IpAddress) -> Result<(), &'static str> {
    let mut device = Loopback::new(Medium::Ip);
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = 0x82a1_62bf; // deterministic test only
    let mut iface = Interface::new(config, &mut device, Instant::from_millis(0));
    let prefix = match ip { IpAddress::Ipv4(_) => 32, IpAddress::Ipv6(_) => 128 };
    iface.update_ip_addrs(|addresses| { addresses.push(IpCidr::new(ip, prefix)).unwrap(); });
    let mut sockets = SocketSet::new(vec![]);
    let server = sockets.add(tcp::Socket::new(tcp::SocketBuffer::new(vec![0; 4096]), tcp::SocketBuffer::new(vec![0; 4096])));
    let client = sockets.add(tcp::Socket::new(tcp::SocketBuffer::new(vec![0; 4096]), tcp::SocketBuffer::new(vec![0; 4096])));
    sockets.get_mut::<tcp::Socket>(server).listen(53).map_err(|_| "listen")?;
    sockets.get_mut::<tcp::Socket>(client).connect(iface.context(), (ip, 53), 40000).map_err(|_| "connect")?;
    // Root-name query: two-byte frame prefix, 12-byte header, root, type, class.
    let query = [0u8,17,0x12,0x34,1,0,0,1,0,0,0,0,0,0,0,0,1,0,1];
    let mut expected = query; expected[4] = 0x81; expected[5] = 0x80;
    let mut sent = 0; let mut received = 0; let mut echoed = 0; let mut returned = 0;
    let mut server_buf = [0u8; 19]; let mut client_buf = [0u8; 19];
    for tick in 0..10_000i64 {
        iface.poll(Instant::from_millis(tick), &mut device, &mut sockets);
        let c = sockets.get_mut::<tcp::Socket>(client);
        if c.can_send() && sent < query.len() {
            let end = if sent == 0 { 1 } else { query.len() };
            sent += c.send_slice(&query[sent..end]).map_err(|_| "send")?;
        }
        if c.can_recv() && returned < client_buf.len() {
            returned += c.recv_slice(&mut client_buf[returned..]).map_err(|_| "receive reply")?;
        }
        let s = sockets.get_mut::<tcp::Socket>(server);
        if s.can_recv() && received < server_buf.len() {
            received += s.recv_slice(&mut server_buf[received..]).map_err(|_| "receive query")?;
        }
        if received == query.len() && server_buf != query { return Err("query corruption"); }
        if received == query.len() && s.can_send() && echoed < expected.len() {
            echoed += s.send_slice(&expected[echoed..]).map_err(|_| "send reply")?;
        }
        if returned == expected.len() { return if client_buf == expected { Ok(()) } else { Err("reply corruption") }; }
    }
    Err("poll budget exhausted")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn ipv4_loopback() { exercise(IpAddress::v4(10,231,0,2)).unwrap(); }
    #[test] fn ipv6_loopback() { exercise(IpAddress::v6(0xfd42,0x4250,0,0,0,0,0,2)).unwrap(); }
}

mod bridge;
