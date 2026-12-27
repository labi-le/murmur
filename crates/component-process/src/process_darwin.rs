use std::ffi::CString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;
use std::sync::LazyLock;

use super::process::{ProcessError, TCP, UDP};
use super::process_darwin_procargs::{parse_proc_args_exec_path, resolve_exec_path};

const PROCPIDPATHINFO: libc::c_int = 0xb;
const PROCPIDPATHINFOSIZE: usize = 1024;

/// Computed once from `kern.osrelease`.
static STRUCT_SIZE: LazyLock<usize> = LazyLock::new(|| {
    let value = sysctl_string("kern.osrelease").unwrap_or_default();
    let major = value.split('.').next().unwrap_or_default();
    let n = major.parse::<i64>().unwrap_or_default();
    if n >= 22 {
        408
    } else {
        // from darwin-xnu/bsd/netinet/in_pcblist.c:get_pcblist_n
        // size/offset are round up (aligned) to 8 bytes in darwin
        // rup8(sizeof(xinpcb_n)) + rup8(sizeof(xsocket_n)) +
        // 2 * rup8(sizeof(xsockbuf_n)) + rup8(sizeof(xsockstat_n))
        384
    }
});

/// Reads a fixed-size field out of a `pcblist_n` record, failing closed when it is truncated.
fn read_field<const N: usize>(b: &[u8], offset: usize) -> anyhow::Result<[u8; N]> {
    b.get(offset..offset + N)
        .and_then(|field| field.try_into().ok())
        .ok_or_else(|| anyhow::anyhow!("the kernel socket table entry is shorter than the platform layout"))
}

pub(crate) fn find_process_name(network: &str, ip: Option<IpAddr>, port: i32) -> anyhow::Result<(u32, String)> {
    let spath = match network {
        TCP => "net.inet.tcp.pcblist_n",
        UDP => "net.inet.udp.pcblist_n",
        _ => return Err(ProcessError::InvalidNetwork.into()),
    };

    let is_ipv4 = matches!(ip, Some(IpAddr::V4(_)));
    let port = u16::try_from(port).map_err(|_| anyhow::anyhow!("source port {port} does not fit in a u16"))?;

    let buf = sysctl_raw(spath)?;

    let mut item_size = *STRUCT_SIZE;
    if network == TCP {
        // rup8(sizeof(xtcpcb_n))
        item_size += 208;
    }

    let mut fallback_udp_process = String::new();
    // skip the first xinpgen(24 bytes) block
    for i in (24..).step_by(item_size) {
        let Some(record) = buf.get(i..i + item_size) else {
            break;
        };

        // offset of xinpcb_n fields inside one record
        let src_port = u16::from_be_bytes(read_field::<2>(record, 18)?);
        if port != src_port {
            continue;
        }

        // xinpcb_n.inp_vflag
        let [flag] = read_field::<1>(record, 44)?;

        let (src_ip, src_is_ipv4) = if flag & 0x1 > 0 && is_ipv4 {
            // ipv4
            let [a, b, c, d] = read_field::<4>(record, 76)?;
            (Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d))), true)
        } else if flag & 0x2 > 0 && !is_ipv4 {
            // ipv6
            let address = read_field::<16>(record, 64)?;
            (Some(IpAddr::V6(Ipv6Addr::from(address))), false)
        } else {
            continue;
        };
        let src_ip = src_ip.map(unmap);

        // xsocket_n.so_last_pid: the socket block starts at 104, and the pid sits at 68 in it
        if ip == src_ip {
            let pid = read_native_u32(record, 172)?;
            let pp = get_exec_path_from_pid(pid);
            return Ok((0, pp?));
        }

        // udp packet connection may be not equal with srcIP
        if network == UDP && src_ip.is_some_and(|ip| ip.is_unspecified()) && is_ipv4 == src_is_ipv4 {
            fallback_udp_process = get_exec_path_from_pid(read_native_u32(record, 172)?).unwrap_or_default();
        }
    }

    if network == UDP && !fallback_udp_process.is_empty() {
        return Ok((0, fallback_udp_process));
    }

    Err(ProcessError::NotFound.into())
}

pub(crate) fn get_exec_path_from_pid(pid: u32) -> anyhow::Result<String> {
    let pid = libc::c_int::try_from(pid).map_err(|_| anyhow::anyhow!("process id does not fit in a libc::c_int"))?;

    resolve_exec_path(get_exec_path_from_proc_info(pid), || get_exec_path_from_proc_args(pid))
}

#[allow(unsafe_code)]
fn get_exec_path_from_proc_info(pid: libc::c_int) -> anyhow::Result<String> {
    let buffer_size = libc::c_int::try_from(PROCPIDPATHINFOSIZE)
        .map_err(|_| anyhow::anyhow!("the proc_pidinfo buffer size does not fit in a libc::c_int"))?;
    let mut buf = vec![0u8; PROCPIDPATHINFOSIZE];

    // SAFETY: `buf` is a live buffer of the size passed as `buffersize`, and the call only writes
    // within it.
    let ret = unsafe { libc::proc_pidinfo(pid, PROCPIDPATHINFO, 0, buf.as_mut_ptr().cast(), buffer_size) };
    if ret <= 0 {
        return Err(std::io::Error::last_os_error().into());
    }

    Ok(byte_slice_to_string(&buf))
}

fn get_exec_path_from_proc_args(pid: libc::c_int) -> anyhow::Result<String> {
    // proc_pidinfo resolves the path through the process's vnode, which fails once the running
    // binary has been replaced and unlinked (for example by a self-updater). `KERN_PROCARGS2`
    // still holds the path the process was started with.
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let buf = sysctl_raw_mib(&mut mib)?;
    parse_proc_args_exec_path(&buf)
}

pub(crate) fn read_native_u32(b: &[u8], offset: usize) -> anyhow::Result<u32> {
    Ok(u32::from_ne_bytes(read_field::<4>(b, offset)?))
}

fn byte_slice_to_string(b: &[u8]) -> String {
    let end = b.iter().position(|b| *b == 0).unwrap_or(b.len());
    String::from_utf8_lossy(b.get(..end).unwrap_or_default()).into_owned()
}

fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        ip @ IpAddr::V4(_) => ip,
    }
}

/// The kernel reports the size first, then the bytes are read.
#[allow(unsafe_code)]
fn sysctl_raw(name: &str) -> anyhow::Result<Vec<u8>> {
    let name = CString::new(name)?;
    let mut length: libc::size_t = 0;
    // SAFETY: a null `oldp` makes the kernel report the needed length only.
    let ret =
        unsafe { libc::sysctlbyname(name.as_ptr(), ptr::null_mut(), ptr::addr_of_mut!(length), ptr::null_mut(), 0) };
    if ret != 0 {
        return Err(std::io::Error::last_os_error().into());
    }

    let mut buf = vec![0u8; length];
    // SAFETY: `buf` holds exactly the length the kernel asked for above.
    let ret = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            ptr::addr_of_mut!(length),
            ptr::null_mut(),
            0,
        )
    };
    if ret != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    buf.truncate(length);

    Ok(buf)
}

/// The sysctl MIB form, which takes extra arguments such as a pid.
#[allow(unsafe_code)]
fn sysctl_raw_mib(mib: &mut [libc::c_int]) -> anyhow::Result<Vec<u8>> {
    let mib_len = libc::c_uint::try_from(mib.len())
        .map_err(|_| anyhow::anyhow!("the sysctl MIB length does not fit in a libc::c_uint"))?;
    let mut length: libc::size_t = 0;
    // SAFETY: a null `oldp` makes the kernel report the needed length only, and `mib` holds
    // `mib_len` valid entries.
    let ret = unsafe {
        libc::sysctl(mib.as_mut_ptr(), mib_len, ptr::null_mut(), ptr::addr_of_mut!(length), ptr::null_mut(), 0)
    };
    if ret != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if length == 0 {
        return Ok(Vec::new());
    }

    let mut buf = vec![0u8; length];
    // SAFETY: `buf` holds exactly the length the kernel asked for above.
    let ret = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib_len,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            ptr::addr_of_mut!(length),
            ptr::null_mut(),
            0,
        )
    };
    if ret != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    buf.truncate(length);

    Ok(buf)
}

/// The sysctl, which drops the trailing NUL.
fn sysctl_string(name: &str) -> anyhow::Result<String> {
    let value = sysctl_raw(name)?;
    Ok(byte_slice_to_string(&value))
}
