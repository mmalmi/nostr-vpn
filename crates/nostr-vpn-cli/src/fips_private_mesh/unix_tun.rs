#[cfg(any(target_os = "linux", test))]
const LINUX_CAP_NET_ADMIN_BIT: u32 = 12;
#[cfg(target_os = "linux")]
fn ensure_linux_tun_permissions(iface: &str) -> Result<()> {
    if std::fs::metadata("/dev/net/tun").is_err() {
        return Err(anyhow!(linux_tun_setup_error(
            iface,
            "missing /dev/net/tun device"
        )));
    }

    if let Ok(status) = std::fs::read_to_string("/proc/self/status")
        && linux_cap_eff_has_net_admin(&status) == Some(false)
    {
        return Err(anyhow!(linux_tun_setup_error(
            iface,
            "current process lacks CAP_NET_ADMIN"
        )));
    }

    Ok(())
}
#[cfg(any(target_os = "linux", test))]
fn linux_cap_eff_has_net_admin(status: &str) -> Option<bool> {
    let value = status
        .lines()
        .find_map(|line| line.trim_start().strip_prefix("CapEff:"))?
        .trim();
    let caps = u64::from_str_radix(value, 16).ok()?;
    Some((caps & (1_u64 << LINUX_CAP_NET_ADMIN_BIT)) != 0)
}
#[cfg(any(target_os = "linux", test))]
fn linux_tun_setup_error(iface: &str, reason: &str) -> String {
    format!(
        "Linux tunnel setup requires CAP_NET_ADMIN and /dev/net/tun before FIPS can create {iface}: {reason}. For a foreground session run `sudo nvpn start --connect` or `sudo nvpn connect`; for unattended use install/start the system service. In Docker add `--cap-add NET_ADMIN --device /dev/net/tun`."
    )
}

#[cfg(target_os = "linux")]
fn fips_tun_create_context(iface: &str) -> String {
    linux_tun_setup_error(iface, "kernel rejected TUN creation")
}

#[cfg(target_os = "macos")]
fn fips_tun_create_context(iface: &str) -> String {
    format!("failed to create FIPS tunnel {iface}")
}

#[cfg(target_os = "linux")]
struct SystemTun(LinuxVnetTun);
#[cfg(target_os = "macos")]
struct SystemTun {
    socket: TunSocket,
    read_cap: usize,
}
#[cfg(target_os = "linux")]
impl SystemTun {
    fn new(iface: &str, _tunnel_mtu: u16) -> Result<Self> {
        LinuxVnetTun::new(iface).map(Self)
    }

    fn set_non_blocking(self) -> Result<Self> {
        self.0.set_non_blocking().map(Self)
    }

    fn name(&self) -> Result<String> {
        Ok(self.0.name().to_string())
    }

    fn read_buffer_len(&self) -> usize {
        LINUX_VIRTIO_NET_HDR_LEN + 65_535
    }

    fn read_packets_into(
        &self,
        scratch: &mut [u8],
        endpoint: &FipsEndpoint,
        batch: &mut TunPipelineBatch,
    ) -> io::Result<usize> {
        self.0.read_packets_into(scratch, endpoint, batch)
    }
}

#[cfg(target_os = "linux")]
impl AsRawFd for SystemTun {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

#[cfg(target_os = "macos")]
impl SystemTun {
    fn new(iface: &str, tunnel_mtu: u16) -> Result<Self> {
        let read_cap = (usize::from(tunnel_mtu))
            .saturating_add(64)
            .clamp(1500, MESH_MAX_MTU as usize + 64);
        Ok(Self {
            socket: TunSocket::new(iface)?,
            read_cap,
        })
    }

    fn set_non_blocking(self) -> Result<Self> {
        Ok(Self {
            socket: self.socket.set_non_blocking()?,
            read_cap: self.read_cap,
        })
    }

    fn name(&self) -> Result<String> {
        self.socket.name().map_err(Into::into)
    }

    fn read_packets_into(
        &self,
        spare_buf: &mut Option<FipsEndpointData>,
        endpoint: &FipsEndpoint,
        batch: &mut TunPipelineBatch,
    ) -> io::Result<usize> {
        read_plain_tun_packets_into(&self.socket, self.read_cap, spare_buf, endpoint, batch)
    }
}

#[cfg(target_os = "macos")]
impl AsRawFd for SystemTun {
    fn as_raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }
}

#[cfg(target_os = "macos")]
fn read_plain_tun_packets_into(
    tun: &TunSocket,
    read_cap: usize,
    spare_buf: &mut Option<FipsEndpointData>,
    endpoint: &FipsEndpoint,
    batch: &mut TunPipelineBatch,
) -> io::Result<usize> {
    let fd = tun.as_raw_fd();
    loop {
        let mut data = spare_buf
            .take()
            .unwrap_or_else(|| endpoint.alloc_send_buffer(read_cap));
        let mut eof = false;
        let read_result = unsafe {
            data.write_payload_uninit(read_cap, |dst| {
                let mut header = [0_u8; 4];
                let iov = [
                    libc::iovec {
                        iov_base: header.as_mut_ptr().cast::<libc::c_void>(),
                        iov_len: header.len(),
                    },
                    libc::iovec {
                        iov_base: dst.as_mut_ptr().cast::<libc::c_void>(),
                        iov_len: dst.len(),
                    },
                ];
                let read_len = libc::readv(fd, iov.as_ptr(), iov.len() as libc::c_int);
                if read_len < 0 {
                    return Err(io::Error::last_os_error());
                }
                if read_len == 0 {
                    eof = true;
                    return Ok(0);
                }
                let read_len = read_len as usize;
                if read_len <= header.len() {
                    return Ok(0);
                }
                let af = u32::from_be_bytes(header);
                if af != libc::AF_INET as u32 && af != libc::AF_INET6 as u32 {
                    return Ok(0);
                }
                Ok(read_len - header.len())
            })
        };
        match read_result {
            Ok(0) => {
                *spare_buf = Some(data);
                if eof {
                    return Ok(0);
                }
            }
            Ok(_) => {
                push_tun_pipeline_packet_owned_finalized(batch, data);
                return Ok(1);
            }
            Err(error) => {
                *spare_buf = Some(data);
                return Err(error);
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn push_tun_pipeline_packet_owned_finalized(
    batch: &mut TunPipelineBatch,
    bytes: FipsEndpointData,
) {
    if fips_unix_packet_debug_enabled() {
        eprintln!(
            "fips: TUN -> mesh {} bytes {}",
            bytes.len(),
            describe_ip_packet(bytes.as_slice())
        );
    }
    batch.push(TunPipelinePacket::from_data(bytes));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]

include!("unix_tun_workers.rs");
include!("unix_tun_write.rs");
#[cfg(any(target_os = "linux", target_os = "macos"))]
include!("unix_tun_debug.rs");

#[cfg(target_os = "windows")]
include!("windows_runtime_type.rs");
