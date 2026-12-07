use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use crate::iface::iface;

use super::bind::{is_global_unicast, parse_addr_port};
use super::control::{ControlFn, StdDialer, StdListenConfig, add_control_to_dialer, add_control_to_listen_config};

fn bind_control(iface_idx: i32) -> ControlFn {
    Arc::new(move |_ctx, network, address, fd| {
        Box::pin(async move {
            if let Some(addr_port) = parse_addr_port(&address)
                && !is_global_unicast(Some(addr_port.ip()))
            {
                return Ok(());
            }

            match network.as_str() {
                "tcp6" | "udp6" | "ip6" => set_sockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF, iface_idx),
                _ => set_sockopt_int(fd, libc::IPPROTO_IP, libc::IP_BOUND_IF, iface_idx),
            }
        })
    })
}

#[expect(
    unsafe_code,
    reason = "`setsockopt` is a raw FFI call; the SAFETY comment below states the descriptor and buffer invariants"
)]
fn set_sockopt_int(fd: usize, level: libc::c_int, optname: libc::c_int, value: libc::c_int) -> anyhow::Result<()> {
    let fd =
        libc::c_int::try_from(fd).map_err(|_| anyhow::anyhow!("socket descriptor {fd} does not fit in a c_int"))?;
    let optlen = libc::socklen_t::try_from(size_of::<libc::c_int>())
        .map_err(|_| anyhow::anyhow!("c_int size does not fit in a socklen_t"))?;
    // SAFETY: `fd` is a live socket, `value` outlives the call, and `optlen` is its exact size.
    let rc = unsafe { libc::setsockopt(fd, level, optname, std::ptr::addr_of!(value).cast(), optlen) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

pub(crate) async fn bind_iface_to_dialer(
    iface_name: &str,
    dialer: &mut StdDialer,
    _network: &str,
    _destination: Option<IpAddr>,
) -> anyhow::Result<()> {
    let iface_obj = iface::resolve_interface(iface_name).await?;

    add_control_to_dialer(dialer, bind_control(iface_obj.index));
    Ok(())
}

pub(crate) async fn bind_iface_to_listen_config(
    iface_name: &str,
    lc: &mut StdListenConfig,
    _network: &str,
    address: &str,
    _r_addr_port: Option<SocketAddr>,
) -> anyhow::Result<String> {
    let iface_obj = iface::resolve_interface(iface_name).await?;

    add_control_to_listen_config(lc, bind_control(iface_obj.index));
    Ok(address.to_owned())
}

#[must_use]
pub fn parse_network(network: &str, _addr: Option<IpAddr>) -> String {
    network.to_owned()
}
