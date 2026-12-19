//! TCP sockets backed only by authenticated mesh packets. No host IP interface.
use super::{DirectTunWriteBatch, FIPS_MESH_RECV_BURST, FipsPrivateMeshRuntime};
use anyhow::{Context, Result};
use fips_endpoint::FipsEndpointData;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpCidr};
use std::collections::VecDeque;
use std::future::poll_fn;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant as Clock};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};

pub(super) const LIMIT: usize = 128;

#[derive(Default)]
struct Packets {
    mtu: usize,
    incoming: VecDeque<Vec<u8>>,
    outgoing: Vec<FipsEndpointData>,
}

struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut Vec<FipsEndpointData>);

impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, read: F) -> R {
        read(&self.0)
    }
}

impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, write: F) -> R {
        let mut bytes = vec![0; len];
        let result = write(&mut bytes);
        self.0.push(FipsEndpointData::new(bytes));
        result
    }
}

impl Device for Packets {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        Some((Rx(self.incoming.pop_front()?), Tx(&mut self.outgoing)))
    }

    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        (self.outgoing.len() < FIPS_MESH_RECV_BURST).then_some(Tx(&mut self.outgoing))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct Network {
    interface: Interface,
    sockets: SocketSet<'static>,
    closing: Vec<(SocketHandle, Clock)>,
}

pub(super) struct Stack {
    pub(super) local: Ipv4Addr,
    mtu: usize,
    network: Mutex<Network>,
    changed: Notify,
}

impl Stack {
    pub(super) fn new(local: Ipv4Addr, mtu: usize) -> Arc<Self> {
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = rand::random();
        let mut device = Packets {
            mtu,
            ..Default::default()
        };
        let mut interface = Interface::new(config, &mut device, Instant::ZERO);
        interface.update_ip_addrs(|ips| ips.push(IpCidr::new(local.into(), 32)).unwrap());
        Arc::new(Self {
            local,
            mtu,
            network: Mutex::new(Network {
                interface,
                sockets: SocketSet::new(vec![]),
                closing: vec![],
            }),
            changed: Notify::new(),
        })
    }

    pub(super) async fn connect(&self, remote: SocketAddrV4) -> io::Result<Connection<'_>> {
        let (handle, port) = {
            let mut network = self.network.lock().unwrap();
            if network.sockets.iter().count() >= LIMIT {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let mut port = rand::random_range(49152..=65535);
            while network.sockets.iter().any(|(handle, _)| {
                network
                    .sockets
                    .get::<tcp::Socket>(handle)
                    .local_endpoint()
                    .is_some_and(|ep| ep.port == port)
            }) {
                port = port.wrapping_add(1).max(49152);
            }
            let mut socket = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; 65536]),
                tcp::SocketBuffer::new(vec![0; 65536]),
            );
            socket.set_congestion_control(tcp::CongestionControl::Cubic);
            socket.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));
            socket
                .connect(
                    network.interface.context(),
                    (*remote.ip(), remote.port()),
                    (self.local, port),
                )
                .map_err(|_| io::ErrorKind::InvalidInput)?;
            (network.sockets.add(socket), port)
        };
        let stream = Connection {
            stack: self,
            handle,
            bound: SocketAddrV4::new(self.local, port),
        };
        self.changed.notify_one();
        poll_fn(|cx| {
            stream.with_socket(|socket| {
                if socket.may_send() {
                    Poll::Ready(Ok(()))
                } else if socket.is_open() {
                    socket.register_send_waker(cx.waker());
                    Poll::Pending
                } else {
                    Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionRefused)))
                }
            })
        })
        .await?;
        Ok(stream)
    }

    pub(super) async fn drive(
        &self,
        mesh: &FipsPrivateMeshRuntime,
        mut rx: mpsc::Receiver<DirectTunWriteBatch>,
    ) -> Result<()> {
        let mut device = Packets {
            mtu: self.mtu,
            ..Default::default()
        };
        let mut runs = Vec::new();
        let start = Clock::now();
        loop {
            let now = Instant::from_micros(start.elapsed().as_micros() as i64);
            let delay = {
                let mut network = self.network.lock().unwrap();
                let Network {
                    interface,
                    sockets,
                    closing,
                } = &mut *network;
                interface.poll(now, &mut device, sockets);
                let mut delay = interface
                    .poll_delay(now, sockets)
                    .map(Duration::from)
                    .unwrap_or(Duration::from_secs(3600));
                closing.retain(|&(handle, deadline)| {
                    let timeout = deadline.saturating_duration_since(Clock::now());
                    if timeout.is_zero() || !sockets.get::<tcp::Socket>(handle).is_open() {
                        sockets.remove(handle);
                        false
                    } else {
                        delay = delay.min(timeout);
                        true
                    }
                });
                delay
            };
            if !device.outgoing.is_empty() {
                mesh.blocking_send_tunnel_packet_batch_owned_with_capacity(
                    std::mem::take(&mut device.outgoing),
                    FIPS_MESH_RECV_BURST,
                    &mut runs,
                )?;
            }
            tokio::select! {
                batch = rx.recv() => {
                    let batch = batch.context("FIPS receive worker stopped")?;
                    for packet in batch.run_slices() {
                        if let Ok(ip) = smoltcp::wire::Ipv4Packet::new_checked(packet)
                            && ip.version() == 4 && ip.next_header() == smoltcp::wire::IpProtocol::Tcp
                            && ip.dst_addr() == self.local {
                            device.incoming.push_back(packet.to_vec());
                        }
                    }
                }
                _ = self.changed.notified() => {}
                _ = tokio::time::sleep(delay) => {}
            }
        }
    }
}

pub(super) struct Connection<'a> {
    stack: &'a Stack,
    handle: SocketHandle,
    pub(super) bound: SocketAddrV4,
}

impl Connection<'_> {
    fn with_socket<T>(&self, f: impl FnOnce(&mut tcp::Socket<'_>) -> T) -> T {
        f(self
            .stack
            .network
            .lock()
            .unwrap()
            .sockets
            .get_mut(self.handle))
    }
}

impl AsyncRead for Connection<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.with_socket(|socket| {
            if socket.can_recv() {
                let n = socket
                    .recv_slice(buf.initialize_unfilled())
                    .map_err(io::Error::other)?;
                buf.advance(n);
                self.stack.changed.notify_one();
                Poll::Ready(Ok(()))
            } else if socket.may_recv() {
                socket.register_recv_waker(cx.waker());
                Poll::Pending
            } else if socket.state() == tcp::State::Closed {
                Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
            } else {
                Poll::Ready(Ok(()))
            }
        })
    }
}

impl AsyncWrite for Connection<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.with_socket(|socket| {
            if !socket.may_send() {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            if !socket.can_send() {
                socket.register_send_waker(cx.waker());
                return Poll::Pending;
            }
            let n = socket.send_slice(buf).map_err(io::Error::other)?;
            self.stack.changed.notify_one();
            Poll::Ready(Ok(n))
        })
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.with_socket(|socket| socket.close());
        self.stack.changed.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for Connection<'_> {
    fn drop(&mut self) {
        let mut network = self.stack.network.lock().unwrap();
        let socket = network.sockets.get_mut::<tcp::Socket>(self.handle);
        if socket.may_send() || socket.may_recv() {
            socket.abort();
        }
        // Keep the final bytes and FIN alive for retransmission after the client exits.
        network
            .closing
            .push((self.handle, Clock::now() + Duration::from_secs(30)));
        self.stack.changed.notify_one();
    }
}

#[cfg(test)]
mod tests;
