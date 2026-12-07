#![cfg(target_os = "macos")]

use std::net::IpAddr;

use anyhow::Result;
use tokio::net::TcpStream;

use murmur_transport::socks5::socks5;

const PF_OUT: u8 = 2;
const IOC_OUT: u32 = 0x4000_0000;
const IOC_IN: u32 = 0x8000_0000;
const IOC_INOUT: u32 = IOC_IN | IOC_OUT;
const IOC_PARM_MASK: u32 = 0x1FFF;

/// the anonymous `struct pfioc_natlook` literal.
#[repr(C)]
#[derive(Clone, Copy)]
struct PfiocNatlook {
    saddr: [u8; 16],
    daddr: [u8; 16],
    rsaddr: [u8; 16],
    rdaddr: [u8; 16],
    sxport: [u8; 4],
    dxport: [u8; 4],
    rsxport: [u8; 4],
    rdxport: [u8; 4],
    af: u8,
    proto: u8,
    proto_variant: u8,
    direction: u8,
}

/// The ioctl length field carries the `struct pfioc_natlook` size, whose layout the ABI fixes:
/// four 16-byte addresses, four 4-byte ports and four trailing bytes.
const LEN: u32 = 4 * 16 + 4 * 4 + 4;
const _: () = assert!(size_of::<PfiocNatlook>() == LEN as usize);

const DIOCNATLOOK: u64 = (IOC_INOUT | ((LEN & IOC_PARM_MASK) << 16) | (('D' as u32) << 8) | 0x17) as u64;

#[expect(unsafe_code, reason = "libc::open plus an ioctl on a repr(C) buffer")]
pub(crate) fn parser_packet(c: &TcpStream) -> Result<socks5::Addr> {
    // Safety: `/dev/pf` is opened read-only, the fd is closed before returning on every path, and
    // the ioctl buffer's size matches `PfiocNatlook`'s `#[repr(C)]` layout exactly.
    unsafe {
        let fd = libc::open(c"/dev/pf".as_ptr(), libc::O_RDONLY);
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }

        let result = (|| -> Result<socks5::Addr> {
            let mut nl: PfiocNatlook = std::mem::zeroed();
            nl.af = u8::try_from(libc::AF_INET)
                .map_err(|_| anyhow::anyhow!("AF_INET does not fit the natlook address family field"))?;
            nl.proto = u8::try_from(libc::IPPROTO_TCP)
                .map_err(|_| anyhow::anyhow!("IPPROTO_TCP does not fit the natlook protocol field"))?;
            nl.direction = PF_OUT;

            let saddr = c.peer_addr()?;
            let daddr = c.local_addr()?;
            copy_addr(&mut nl.saddr, saddr.ip());
            copy_addr(&mut nl.daddr, daddr.ip());
            let [sport_hi, sport_lo] = saddr.port().to_be_bytes();
            nl.sxport = [sport_hi, sport_lo, 0, 0];
            let [dport_hi, dport_lo] = daddr.port().to_be_bytes();
            nl.dxport = [dport_hi, dport_lo, 0, 0];

            let rc = libc::ioctl(fd, DIOCNATLOOK, std::ptr::addr_of_mut!(nl));
            if rc != 0 {
                return Err(std::io::Error::last_os_error().into());
            }

            let [r0, r1, r2, r3, ..] = nl.rdaddr;
            let [p0, p1, ..] = nl.rdxport;
            Ok(socks5::Addr(vec![socks5::ATYP_IPV4, r0, r1, r2, r3, p0, p1]))
        })();

        libc::close(fd);
        result
    }
}

fn copy_addr(dst: &mut [u8; 16], ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => dst[..4].copy_from_slice(&v4.octets()),
        IpAddr::V6(v6) => dst.copy_from_slice(&v6.octets()),
    }
}
