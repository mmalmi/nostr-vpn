use std::{
    collections::HashMap,
    ffi::CStr,
    io, mem,
    net::Ipv4Addr,
    thread,
};

use tokio::sync::mpsc;

const NETLINK_HEADER_LEN: usize = 16;
const IFADDR_MESSAGE_LEN: usize = 8;
const IFINFO_MESSAGE_LEN: usize = 16;
const ROUTE_MESSAGE_LEN: usize = 12;
const ROUTE_ATTRIBUTE_HEADER_LEN: usize = 4;
const NETLINK_ALIGNMENT: usize = 4;
const NETLINK_ATTRIBUTE_TYPE_MASK: u16 = 0x3fff;
const NETLINK_MESSAGE_NOOP: u16 = 1;
const NETLINK_MESSAGE_ERROR: u16 = 2;
const NETLINK_MESSAGE_DONE: u16 = 3;
const NLM_F_REQUEST_U16: u16 = 1;
const NLM_F_DUMP_U16: u16 = 0x300;
const RT_TABLE_MAIN_U32: u32 = 254;
const RT_TABLE_LOCAL_U8: u8 = 255;
const RTN_UNICAST_U8: u8 = 1;
const RT_SCOPE_LINK_U8: u8 = 253;
const RT_SCOPE_HOST_U8: u8 = 254;
const RTNH_F_ONLINK_U32: u32 = 4;
const RTA_OIF_U16: u16 = 4;
const RTA_GATEWAY_U16: u16 = 5;
const RTA_PRIORITY_U16: u16 = 6;
const RTA_PREFSRC_U16: u16 = 7;
const RTA_MULTIPATH_U16: u16 = 9;
const RTA_TABLE_U16: u16 = 15;
const IFLA_IFNAME_U16: u16 = 3;
const IFLA_MASTER_U16: u16 = 10;
const IFF_LOWER_UP_U32: u32 = 1 << 16;
const LINK_STATE_FLAGS_MASK: u32 =
    (libc::IFF_UP as u32) | (libc::IFF_RUNNING as u32) | IFF_LOWER_UP_U32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinuxNetlinkIpv4DefaultRoute {
    pub(crate) interface: String,
    pub(crate) gateway: Ipv4Addr,
    pub(crate) source: Option<Ipv4Addr>,
    pub(crate) metric: u32,
    pub(crate) on_link: bool,
}

#[derive(Debug, Eq, Hash, PartialEq)]
struct LinuxInterfaceAddressKey {
    family: u8,
    prefix_len: u8,
    interface_index: u32,
    address: Vec<u8>,
    local: Vec<u8>,
}

struct LinuxLinkEvent {
    index: u32,
    flags: u32,
    name: Option<String>,
    has_master: bool,
}

#[derive(Default)]
struct LinuxRouteEventDeduper {
    interface_addresses: HashMap<LinuxInterfaceAddressKey, (u8, u32)>,
    link_states: HashMap<u32, u32>,
}

impl LinuxRouteEventDeduper {
    // Network managers may renew an unchanged address by sending RTM_NEWADDR
    // with only IFA_CACHEINFO timestamps changed, and container runtimes
    // frequently churn veth/bridge links and link-local/non-default routes.
    // Ignore non-underlay noise so it does not trigger full route sampling.
    fn has_meaningful_change(&mut self, packet: &[u8]) -> bool {
        let mut offset = 0;
        let mut changed = false;
        while offset < packet.len() {
            let Some(header) = packet.get(offset..offset + NETLINK_HEADER_LEN) else {
                return true;
            };
            let Some(message_len) = read_ne_u32(header).map(|len| len as usize) else {
                return true;
            };
            let Some(message_end) = offset.checked_add(message_len) else {
                return true;
            };
            if message_len < NETLINK_HEADER_LEN || message_end > packet.len() {
                return true;
            }
            let message_type = read_ne_u16(&header[4..]).unwrap_or_default();
            let payload = &packet[offset + NETLINK_HEADER_LEN..message_end];
            match message_type {
                libc::RTM_NEWADDR => {
                    let Some((key, state)) = parse_interface_address(payload) else {
                        return true;
                    };
                    if is_ignored_address_scope(state.0) {
                        // Link-local/host addresses are never selected as physical underlays.
                    } else if self.interface_addresses.insert(key, state) != Some(state) {
                        changed = true;
                    }
                }
                libc::RTM_DELADDR => {
                    let Some((key, state)) = parse_interface_address(payload) else {
                        return true;
                    };
                    if !is_ignored_address_scope(state.0) {
                        self.interface_addresses.remove(&key);
                        changed = true;
                    }
                }
                libc::RTM_NEWROUTE | libc::RTM_DELROUTE => {
                    if route_notification_is_meaningful(payload) {
                        changed = true;
                    }
                }
                libc::RTM_NEWLINK => {
                    let Some(link) = parse_link_event(payload) else {
                        return true;
                    };
                    if !link.has_master && !is_ignored_virtual_link_name(link.name.as_deref()) {
                        let state = link.flags & LINK_STATE_FLAGS_MASK;
                        if self.link_states.insert(link.index, state) != Some(state) {
                            changed = true;
                        }
                    }
                }
                libc::RTM_DELLINK => {
                    let Some(link) = parse_link_event(payload) else {
                        return true;
                    };
                    if !link.has_master && !is_ignored_virtual_link_name(link.name.as_deref()) {
                        self.link_states.remove(&link.index);
                        changed = true;
                    }
                }
                NETLINK_MESSAGE_NOOP | NETLINK_MESSAGE_DONE => {}
                _ => changed = true,
            }
            offset += align_netlink(message_len);
        }
        changed
    }
}

fn is_ignored_address_scope(scope: u8) -> bool {
    scope == RT_SCOPE_LINK_U8 || scope == RT_SCOPE_HOST_U8
}

fn is_ignored_virtual_link_name(name: Option<&str>) -> bool {
    let Some(name) = name else {
        return false;
    };
    name.starts_with("veth")
        || name == "docker0"
        || name.strip_prefix("br-").is_some_and(|suffix| {
            suffix.len() == 12 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
}

fn route_notification_is_meaningful(payload: &[u8]) -> bool {
    let Some(header) = payload.get(..ROUTE_MESSAGE_LEN) else {
        return true;
    };
    let dst_len = header[1];
    let table = header[4];
    let route_type = header[7];
    table != RT_TABLE_LOCAL_U8 && route_type == RTN_UNICAST_U8 && dst_len == 0
}

fn parse_link_event(payload: &[u8]) -> Option<LinuxLinkEvent> {
    let header = payload.get(..IFINFO_MESSAGE_LEN)?;
    let index = read_ne_u32(&header[4..])?;
    let flags = read_ne_u32(&header[8..])?;
    let mut name = None;
    let mut has_master = false;
    let mut offset = IFINFO_MESSAGE_LEN;

    while offset < payload.len() {
        let attribute_header = payload.get(offset..offset + ROUTE_ATTRIBUTE_HEADER_LEN)?;
        let attribute_len = usize::from(read_ne_u16(attribute_header)?);
        let attribute_end = offset.checked_add(attribute_len)?;
        if attribute_len < ROUTE_ATTRIBUTE_HEADER_LEN || attribute_end > payload.len() {
            return None;
        }
        let attribute_type = read_ne_u16(&attribute_header[2..])? & NETLINK_ATTRIBUTE_TYPE_MASK;
        let value = &payload[offset + ROUTE_ATTRIBUTE_HEADER_LEN..attribute_end];
        match attribute_type {
            IFLA_IFNAME_U16 => {
                let raw = value.split(|byte| *byte == 0).next().unwrap_or(value);
                if let Ok(parsed) = std::str::from_utf8(raw)
                    && !parsed.is_empty()
                {
                    name = Some(parsed.to_string());
                }
            }
            IFLA_MASTER_U16 => {
                has_master = true;
            }
            _ => {}
        }
        offset += align_netlink(attribute_len);
    }

    Some(LinuxLinkEvent {
        index,
        flags,
        name,
        has_master,
    })
}

fn parse_interface_address(payload: &[u8]) -> Option<(LinuxInterfaceAddressKey, (u8, u32))> {
    let header = payload.get(..IFADDR_MESSAGE_LEN)?;
    let family = header[0];
    let prefix_len = header[1];
    let mut flags = u32::from(header[2]);
    let scope = header[3];
    let interface_index = read_ne_u32(&header[4..])?;
    let mut address = Vec::new();
    let mut local = Vec::new();
    let mut offset = IFADDR_MESSAGE_LEN;

    while offset < payload.len() {
        let attribute_header = payload.get(offset..offset + ROUTE_ATTRIBUTE_HEADER_LEN)?;
        let attribute_len = usize::from(read_ne_u16(attribute_header)?);
        let attribute_end = offset.checked_add(attribute_len)?;
        if attribute_len < ROUTE_ATTRIBUTE_HEADER_LEN || attribute_end > payload.len() {
            return None;
        }
        let attribute_type = read_ne_u16(&attribute_header[2..])? & NETLINK_ATTRIBUTE_TYPE_MASK;
        let value = &payload[offset + ROUTE_ATTRIBUTE_HEADER_LEN..attribute_end];
        match attribute_type {
            libc::IFA_ADDRESS => address.extend_from_slice(value),
            libc::IFA_LOCAL => local.extend_from_slice(value),
            libc::IFA_FLAGS => flags = read_ne_u32(value)?,
            _ => {}
        }
        offset += align_netlink(attribute_len);
    }

    if address.is_empty() && local.is_empty() {
        return None;
    }
    Some((
        LinuxInterfaceAddressKey {
            family,
            prefix_len,
            interface_index,
            address,
            local,
        },
        (scope, flags),
    ))
}

fn read_ne_u16(bytes: &[u8]) -> Option<u16> {
    Some(u16::from_ne_bytes(bytes.get(..2)?.try_into().ok()?))
}

fn read_ne_u32(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_ne_bytes(bytes.get(..4)?.try_into().ok()?))
}

const fn align_netlink(len: usize) -> usize {
    (len + NETLINK_ALIGNMENT - 1) & !(NETLINK_ALIGNMENT - 1)
}

pub(crate) fn spawn_linux_route_change_monitor() -> Option<mpsc::Receiver<()>> {
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE) };
    if fd < 0 {
        eprintln!(
            "daemon: failed to open Linux netlink route monitor socket: {}",
            io::Error::last_os_error()
        );
        return None;
    }

    let groups = (libc::RTMGRP_LINK
        | libc::RTMGRP_IPV4_IFADDR
        | libc::RTMGRP_IPV6_IFADDR
        | libc::RTMGRP_IPV4_ROUTE
        | libc::RTMGRP_IPV6_ROUTE) as u32;
    let mut addr = unsafe { mem::zeroed::<libc::sockaddr_nl>() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    addr.nl_pid = 0;
    addr.nl_groups = groups;
    let bind_result = unsafe {
        libc::bind(
            fd,
            (&addr as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
            mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if bind_result < 0 {
        let error = io::Error::last_os_error();
        unsafe {
            libc::close(fd);
        }
        eprintln!("daemon: failed to bind Linux netlink route monitor: {error}");
        return None;
    }

    let (tx, rx) = mpsc::channel(1);
    let spawn_result = thread::Builder::new()
        .name("nvpn-linux-route-monitor".to_string())
        .spawn(move || {
            let _fd = LinuxRouteMonitorFd(fd);
            let mut buf = [0_u8; 8192];
            let mut deduper = LinuxRouteEventDeduper::default();
            loop {
                let read = unsafe {
                    libc::recv(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len(), 0)
                };
                if read < 0 {
                    eprintln!(
                        "daemon: Linux netlink route monitor read failed: {}",
                        io::Error::last_os_error()
                    );
                    break;
                }
                if read == 0 {
                    continue;
                }
                if !deduper.has_meaningful_change(&buf[..read.unsigned_abs()]) {
                    continue;
                }
                match tx.try_send(()) {
                    Ok(()) | Err(mpsc::error::TrySendError::Full(())) => {}
                    Err(mpsc::error::TrySendError::Closed(())) => break,
                }
            }
        });

    match spawn_result {
        Ok(_) => Some(rx),
        Err(error) => {
            unsafe {
                libc::close(fd);
            }
            eprintln!("daemon: failed to spawn Linux netlink route monitor: {error}");
            None
        }
    }
}

struct LinuxRouteMonitorFd(libc::c_int);

impl Drop for LinuxRouteMonitorFd {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.0);
        }
    }
}

pub(crate) fn capture_linux_ipv4_default_routes_netlink()
-> io::Result<Vec<LinuxNetlinkIpv4DefaultRoute>> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let _fd = LinuxRouteMonitorFd(fd);

    let timeout = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&timeout as *const libc::timeval).cast::<libc::c_void>(),
            mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let mut addr = unsafe { mem::zeroed::<libc::sockaddr_nl>() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    if unsafe {
        libc::bind(
            fd,
            (&addr as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
            mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }

    let mut request = [0_u8; NETLINK_HEADER_LEN + ROUTE_MESSAGE_LEN];
    request[..4].copy_from_slice(&((NETLINK_HEADER_LEN + ROUTE_MESSAGE_LEN) as u32).to_ne_bytes());
    request[4..6].copy_from_slice(&(libc::RTM_GETROUTE as u16).to_ne_bytes());
    request[6..8].copy_from_slice(&(NLM_F_REQUEST_U16 | NLM_F_DUMP_U16).to_ne_bytes());
    request[8..12].copy_from_slice(&1_u32.to_ne_bytes());
    request[NETLINK_HEADER_LEN] = libc::AF_INET as u8;

    let sent = unsafe {
        libc::send(
            fd,
            request.as_ptr().cast::<libc::c_void>(),
            request.len(),
            0,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut routes = Vec::new();
    let mut buf = [0_u8; 16384];
    loop {
        let read = unsafe {
            libc::recv(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len(), 0)
        };
        if read < 0 {
            return Err(io::Error::last_os_error());
        }
        if read == 0 {
            break;
        }
        let done = parse_ipv4_default_route_packet(
            &buf[..read.unsigned_abs()],
            &mut routes,
            resolve_interface_name_by_index,
        )?;
        if done {
            break;
        }
    }

    Ok(routes)
}

fn resolve_interface_name_by_index(index: u32) -> Option<String> {
    let mut name_buf = [0 as libc::c_char; libc::IFNAMSIZ];
    let ptr = unsafe { libc::if_indextoname(index, name_buf.as_mut_ptr()) };
    if ptr.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .ok()
        .map(ToOwned::to_owned)
}

fn parse_ipv4_default_route_packet(
    packet: &[u8],
    routes: &mut Vec<LinuxNetlinkIpv4DefaultRoute>,
    mut resolve_ifname: impl FnMut(u32) -> Option<String>,
) -> io::Result<bool> {
    let mut offset = 0;
    while offset < packet.len() {
        let Some(header) = packet.get(offset..offset + NETLINK_HEADER_LEN) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated netlink route header",
            ));
        };
        let Some(message_len) = read_ne_u32(header).map(|len| len as usize) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid netlink route length",
            ));
        };
        let Some(message_end) = offset.checked_add(message_len) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "overflowing netlink route length",
            ));
        };
        if message_len < NETLINK_HEADER_LEN || message_end > packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "out-of-bounds netlink route message",
            ));
        }
        let message_type = read_ne_u16(&header[4..]).unwrap_or_default();
        let payload = &packet[offset + NETLINK_HEADER_LEN..message_end];
        match message_type {
            NETLINK_MESSAGE_DONE => return Ok(true),
            NETLINK_MESSAGE_ERROR => {
                let code = payload
                    .get(..4)
                    .and_then(|bytes| bytes.try_into().ok())
                    .map(i32::from_ne_bytes)
                    .unwrap_or(-libc::EINVAL);
                if code != 0 {
                    return Err(io::Error::from_raw_os_error(-code));
                }
            }
            libc::RTM_NEWROUTE => {
                if let Some(route) =
                    parse_ipv4_default_route_rtmsg(payload, &mut resolve_ifname)?
                {
                    routes.push(route);
                }
            }
            NETLINK_MESSAGE_NOOP => {}
            _ => {}
        }
        offset += align_netlink(message_len);
    }
    Ok(false)
}

fn parse_ipv4_default_route_rtmsg(
    payload: &[u8],
    resolve_ifname: &mut impl FnMut(u32) -> Option<String>,
) -> io::Result<Option<LinuxNetlinkIpv4DefaultRoute>> {
    let Some(header) = payload.get(..ROUTE_MESSAGE_LEN) else {
        return Ok(None);
    };
    let family = header[0];
    let dst_len = header[1];
    let mut table = u32::from(header[4]);
    let route_type = header[7];
    let flags = read_ne_u32(&header[8..]).unwrap_or_default();
    if family != libc::AF_INET as u8 || dst_len != 0 || route_type != RTN_UNICAST_U8 {
        return Ok(None);
    }

    let mut oif = None;
    let mut gateway = Ipv4Addr::UNSPECIFIED;
    let mut source = None;
    let mut metric = 0;
    let mut offset = ROUTE_MESSAGE_LEN;

    while offset < payload.len() {
        let Some(attribute_header) = payload.get(offset..offset + ROUTE_ATTRIBUTE_HEADER_LEN)
        else {
            break;
        };
        let Some(attribute_len) = read_ne_u16(attribute_header).map(usize::from) else {
            break;
        };
        let Some(attribute_end) = offset.checked_add(attribute_len) else {
            break;
        };
        if attribute_len < ROUTE_ATTRIBUTE_HEADER_LEN || attribute_end > payload.len() {
            break;
        }
        let attribute_type =
            read_ne_u16(&attribute_header[2..]).unwrap_or_default() & NETLINK_ATTRIBUTE_TYPE_MASK;
        let value = &payload[offset + ROUTE_ATTRIBUTE_HEADER_LEN..attribute_end];
        match attribute_type {
            RTA_TABLE_U16 => {
                if let Some(parsed) = read_ne_u32(value) {
                    table = parsed;
                }
            }
            RTA_OIF_U16 => {
                oif = read_ne_u32(value);
            }
            RTA_GATEWAY_U16 => {
                if let Ok(octets) = <[u8; 4]>::try_from(value) {
                    gateway = Ipv4Addr::from(octets);
                }
            }
            RTA_PREFSRC_U16 => {
                if let Ok(octets) = <[u8; 4]>::try_from(value) {
                    source = Some(Ipv4Addr::from(octets));
                }
            }
            RTA_PRIORITY_U16 => {
                if let Some(parsed) = read_ne_u32(value) {
                    metric = parsed;
                }
            }
            RTA_MULTIPATH_U16 => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "multipath IPv4 default route requires ip fallback",
                ));
            }
            _ => {}
        }
        offset += align_netlink(attribute_len);
    }

    if table != RT_TABLE_MAIN_U32 {
        return Ok(None);
    }
    let Some(interface) = oif.and_then(resolve_ifname) else {
        return Ok(None);
    };
    Ok(Some(LinuxNetlinkIpv4DefaultRoute {
        interface,
        gateway,
        source,
        metric,
        on_link: (flags & RTNH_F_ONLINK_U32) != 0,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_identical_address_notifications_are_suppressed() {
        let mut deduper = LinuxRouteEventDeduper::default();
        let first = address_message(libc::RTM_NEWADDR, [10, 44, 155, 172], 10);
        let refreshed_lifetime = address_message(libc::RTM_NEWADDR, [10, 44, 155, 172], 20);

        assert!(deduper.has_meaningful_change(&first));
        assert!(!deduper.has_meaningful_change(&refreshed_lifetime));
    }

    #[test]
    fn removed_or_changed_addresses_remain_meaningful() {
        let mut deduper = LinuxRouteEventDeduper::default();
        let first = address_message(libc::RTM_NEWADDR, [10, 44, 155, 172], 10);
        let removed = address_message(libc::RTM_DELADDR, [10, 44, 155, 172], 11);
        let readded = address_message(libc::RTM_NEWADDR, [10, 44, 155, 172], 12);

        assert!(deduper.has_meaningful_change(&first));
        assert!(deduper.has_meaningful_change(&removed));
        assert!(deduper.has_meaningful_change(&readded));
    }

    #[test]
    fn route_notifications_remain_meaningful() {
        let mut packet = vec![0_u8; NETLINK_HEADER_LEN];
        packet[..4].copy_from_slice(&(NETLINK_HEADER_LEN as u32).to_ne_bytes());
        packet[4..6].copy_from_slice(&libc::RTM_NEWROUTE.to_ne_bytes());

        assert!(LinuxRouteEventDeduper::default().has_meaningful_change(&packet));
    }

    #[test]
    fn link_local_addresses_and_non_default_or_local_routes_are_ignored() {
        let mut deduper = LinuxRouteEventDeduper::default();
        let mut link_local = address_message(libc::RTM_NEWADDR, [169, 254, 1, 2], 10);
        link_local[NETLINK_HEADER_LEN + 3] = RT_SCOPE_LINK_U8;
        assert!(!deduper.has_meaningful_change(&link_local));

        let non_default_route = route_message(
            libc::RTM_NEWROUTE,
            libc::AF_INET as u8,
            24,
            RT_TABLE_MAIN_U32 as u8,
            RTN_UNICAST_U8,
            0,
            &[],
        );
        assert!(!deduper.has_meaningful_change(&non_default_route));

        let local_route = route_message(
            libc::RTM_DELROUTE,
            libc::AF_INET6 as u8,
            0,
            RT_TABLE_LOCAL_U8,
            RTN_UNICAST_U8,
            0,
            &[],
        );
        assert!(!deduper.has_meaningful_change(&local_route));

        let default_route = route_message(
            libc::RTM_NEWROUTE,
            libc::AF_INET as u8,
            0,
            RT_TABLE_MAIN_U32 as u8,
            RTN_UNICAST_U8,
            0,
            &[],
        );
        assert!(deduper.has_meaningful_change(&default_route));
    }

    #[test]
    fn container_veth_and_docker_bridge_links_are_ignored_while_physical_links_trigger() {
        let mut deduper = LinuxRouteEventDeduper::default();
        let veth = link_message(
            libc::RTM_NEWLINK,
            29846,
            (libc::IFF_UP as u32) | IFF_LOWER_UP_U32,
            "veth03daf0a",
            Some(7),
        );
        let docker0 = link_message(libc::RTM_NEWLINK, 7, libc::IFF_UP as u32, "docker0", None);
        let docker_br = link_message(
            libc::RTM_NEWLINK,
            8,
            libc::IFF_UP as u32,
            "br-8766eda16a26",
            None,
        );
        assert!(!deduper.has_meaningful_change(&veth));
        assert!(!deduper.has_meaningful_change(&docker0));
        assert!(!deduper.has_meaningful_change(&docker_br));

        let eth_up = link_message(
            libc::RTM_NEWLINK,
            2,
            (libc::IFF_UP as u32) | (libc::IFF_RUNNING as u32) | IFF_LOWER_UP_U32,
            "enp41s0",
            None,
        );
        let eth_feature_change = link_message(
            libc::RTM_NEWLINK,
            2,
            (libc::IFF_UP as u32) | (libc::IFF_RUNNING as u32) | IFF_LOWER_UP_U32,
            "enp41s0",
            None,
        );
        let eth_carrier_drop = link_message(
            libc::RTM_NEWLINK,
            2,
            libc::IFF_UP as u32,
            "enp41s0",
            None,
        );
        assert!(deduper.has_meaningful_change(&eth_up));
        assert!(!deduper.has_meaningful_change(&eth_feature_change));
        assert!(deduper.has_meaningful_change(&eth_carrier_drop));
    }

    #[test]
    fn netlink_default_route_packet_parses_main_ipv4_default_with_onlink_and_skips_others() {
        let mut attrs = Vec::new();
        append_attribute(&mut attrs, RTA_OIF_U16, &2_u32.to_ne_bytes());
        append_attribute(&mut attrs, RTA_GATEWAY_U16, &[65, 109, 48, 65]);
        append_attribute(&mut attrs, RTA_PREFSRC_U16, &[65, 109, 48, 91]);
        append_attribute(&mut attrs, RTA_PRIORITY_U16, &100_u32.to_ne_bytes());
        append_attribute(&mut attrs, RTA_TABLE_U16, &RT_TABLE_MAIN_U32.to_ne_bytes());

        let mut packet = route_message(
            libc::RTM_NEWROUTE,
            libc::AF_INET as u8,
            0,
            RT_TABLE_MAIN_U32 as u8,
            RTN_UNICAST_U8,
            RTNH_F_ONLINK_U32,
            &attrs,
        );
        let mut other_table_attrs = Vec::new();
        append_attribute(&mut other_table_attrs, RTA_OIF_U16, &3_u32.to_ne_bytes());
        append_attribute(&mut other_table_attrs, RTA_TABLE_U16, &100_u32.to_ne_bytes());
        packet.extend_from_slice(&route_message(
            libc::RTM_NEWROUTE,
            libc::AF_INET as u8,
            0,
            0,
            RTN_UNICAST_U8,
            0,
            &other_table_attrs,
        ));
        let mut done = vec![0_u8; NETLINK_HEADER_LEN];
        done[..4].copy_from_slice(&(NETLINK_HEADER_LEN as u32).to_ne_bytes());
        done[4..6].copy_from_slice(&NETLINK_MESSAGE_DONE.to_ne_bytes());
        packet.extend_from_slice(&done);

        let mut routes = Vec::new();
        let finished = parse_ipv4_default_route_packet(&packet, &mut routes, |index| {
            (index == 2).then(|| "enp41s0".to_string())
        })
        .unwrap();
        assert!(finished);
        assert_eq!(
            routes,
            vec![LinuxNetlinkIpv4DefaultRoute {
                interface: "enp41s0".to_string(),
                gateway: Ipv4Addr::new(65, 109, 48, 65),
                source: Some(Ipv4Addr::new(65, 109, 48, 91)),
                metric: 100,
                on_link: true,
            }]
        );
    }

    fn route_message(
        message_type: u16,
        family: u8,
        dst_len: u8,
        table: u8,
        route_type: u8,
        flags: u32,
        attrs: &[u8],
    ) -> Vec<u8> {
        let mut payload = vec![family, dst_len, 0, 0, table, 0, 0, route_type];
        payload.extend_from_slice(&flags.to_ne_bytes());
        payload.extend_from_slice(attrs);
        let message_len = NETLINK_HEADER_LEN + payload.len();
        let mut message = vec![0_u8; NETLINK_HEADER_LEN];
        message[..4].copy_from_slice(&(message_len as u32).to_ne_bytes());
        message[4..6].copy_from_slice(&message_type.to_ne_bytes());
        message.extend_from_slice(&payload);
        message
    }

    fn link_message(
        message_type: u16,
        index: u32,
        flags: u32,
        name: &str,
        master: Option<u32>,
    ) -> Vec<u8> {
        let mut payload = vec![0_u8; IFINFO_MESSAGE_LEN];
        payload[4..8].copy_from_slice(&index.to_ne_bytes());
        payload[8..12].copy_from_slice(&flags.to_ne_bytes());
        let mut name_bytes = name.as_bytes().to_vec();
        name_bytes.push(0);
        append_attribute(&mut payload, IFLA_IFNAME_U16, &name_bytes);
        if let Some(master_index) = master {
            append_attribute(&mut payload, IFLA_MASTER_U16, &master_index.to_ne_bytes());
        }
        let message_len = NETLINK_HEADER_LEN + payload.len();
        let mut message = vec![0_u8; NETLINK_HEADER_LEN];
        message[..4].copy_from_slice(&(message_len as u32).to_ne_bytes());
        message[4..6].copy_from_slice(&message_type.to_ne_bytes());
        message.extend_from_slice(&payload);
        message
    }

    fn address_message(message_type: u16, address: [u8; 4], cache_stamp: u32) -> Vec<u8> {
        let mut payload = vec![libc::AF_INET as u8, 32, 0, 0];
        payload.extend_from_slice(&1040_u32.to_ne_bytes());
        append_attribute(&mut payload, libc::IFA_LOCAL, &address);
        let mut cache_info = [0xff; 16];
        cache_info[8..12].copy_from_slice(&cache_stamp.to_ne_bytes());
        append_attribute(&mut payload, libc::IFA_CACHEINFO, &cache_info);

        let message_len = NETLINK_HEADER_LEN + payload.len();
        let mut message = vec![0_u8; NETLINK_HEADER_LEN];
        message[..4].copy_from_slice(&(message_len as u32).to_ne_bytes());
        message[4..6].copy_from_slice(&message_type.to_ne_bytes());
        message.extend_from_slice(&payload);
        message
    }

    fn append_attribute(message: &mut Vec<u8>, attribute_type: u16, value: &[u8]) {
        let attribute_len = ROUTE_ATTRIBUTE_HEADER_LEN + value.len();
        message.extend_from_slice(&(attribute_len as u16).to_ne_bytes());
        message.extend_from_slice(&attribute_type.to_ne_bytes());
        message.extend_from_slice(value);
        message.resize(
            message.len() + align_netlink(attribute_len) - attribute_len,
            0,
        );
    }
}
