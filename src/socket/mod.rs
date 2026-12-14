use crate::{Executor, ProtocolIdentity};
use parking_lot::RwLock;
use recv::*;
use send::*;
use socket2::{Domain, Protocol, SockRef, Socket as Socket2, Type};
use std::{
    collections::HashMap,
    io::{Error, ErrorKind},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot},
};

mod filter;
pub(crate) mod recv;
pub(crate) mod send;

pub use filter::{
    FilterConfig,
    rate_limiter::{RateLimiter, RateLimiterBuilder},
};
pub use recv::UnrecognizedFrame;

/// Configuration for the sockets to listen on.
///
/// Default implementation is the UNSPECIFIED ipv4 address with port 9000.
#[derive(Clone, Debug)]
pub enum ListenConfig {
    Ipv4 {
        ip: Ipv4Addr,
        port: u16,
    },
    Ipv6 {
        ip: Ipv6Addr,
        port: u16,
    },
    DualStack {
        ipv4: Ipv4Addr,
        ipv4_port: u16,
        ipv6: Ipv6Addr,
        ipv6_port: u16,
    },
    /// Use pre-created UDP sockets. This allows sharing sockets with other protocol handlers.
    ///
    /// The IPv6 socket should be restricted to IPv6 (`IPV6_V6ONLY`). If it is a dual-stack socket
    /// instead, and no IPv4 socket is provided, IPv4 peers reaching us through it are identified
    /// by their IPv4 address rather than its IPv4-mapped IPv6 form, and are responded to through
    /// it. If an IPv4 socket is provided as well, IPv4 peers reaching us through the dual-stack
    /// socket are identified by their IPv4-mapped address, so that they are responded to through
    /// the socket they contacted. Likewise, a node we are told to contact on an IPv4-mapped
    /// address is contacted through the dual-stack socket then, and on its IPv4 address
    /// otherwise. Note that the IPv4 peers we discover are only contacted by us if an IPv4 socket
    /// is provided.
    FromSockets {
        ipv4: Option<Arc<UdpSocket>>,
        ipv6: Option<Arc<UdpSocket>>,
    },
}

/// How IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are treated. This depends on the sockets in
/// use: only an IPv6 socket that is not restricted to IPv6 (a dual-stack socket) exchanges packets
/// with IPv4 peers using these addresses. We never create such a socket ourselves, but one can be
/// handed to us via [`ListenConfig::FromSockets`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ipv4Mapped {
    /// There is no dual-stack socket, so no socket exchanges packets with these addresses.
    Unused,
    /// The only socket is a dual-stack socket, which makes it the one to reach IPv4 peers with.
    /// These are known by their IPv4 address, so that they can be matched against the address
    /// advertised in their ENR. The socket handlers convert it from and to the mapped address.
    Converted,
    /// There is a dual-stack socket next to an IPv4 socket. The IPv4 peers of the dual-stack
    /// socket are known by their mapped address, which tells them apart from the peers of the
    /// IPv4 socket, so that packets are sent to them through the socket they are known to.
    Kept,
}

impl Ipv4Mapped {
    pub(crate) fn new(listen_config: &ListenConfig) -> Self {
        match listen_config {
            ListenConfig::FromSockets {
                ipv4,
                ipv6: Some(ipv6),
            } if !SockRef::from(ipv6.as_ref()).only_v6().unwrap_or(true) => {
                if ipv4.is_some() {
                    Ipv4Mapped::Kept
                } else {
                    Ipv4Mapped::Converted
                }
            }
            _ => Ipv4Mapped::Unused,
        }
    }

    /// The address a peer is known by, given the source address a socket reported for a packet.
    ///
    /// Returns `None` if the packet can not originate from the address it claims to be from. A
    /// socket that is restricted to IPv6 does not receive packets from IPv4 peers, so an
    /// IPv4-mapped source address is not the IPv4 host it represents. Such a packet is dropped,
    /// so that nothing attributes it to that host.
    pub(crate) fn source_addr(self, src_address: SocketAddr) -> Option<SocketAddr> {
        let Some(ipv4_address) = ipv4_mapped_socket_addr(src_address) else {
            return Some(src_address);
        };
        match self {
            Ipv4Mapped::Unused => None,
            Ipv4Mapped::Converted => Some(ipv4_address),
            Ipv4Mapped::Kept => Some(src_address),
        }
    }

    /// The address to send requests to, for a node that is to be contacted on `socket_addr`.
    ///
    /// A node given by an IPv4-mapped address is contacted on its IPv4 address, which is what its
    /// responses are attributed to. The exception is a dual-stack socket next to an IPv4 socket:
    /// the mapped address then refers to the node as a peer of the dual-stack socket, which may be
    /// the only socket the node (or the NAT in front of it) accepts packets from.
    pub(crate) fn contact_addr(self, socket_addr: SocketAddr) -> SocketAddr {
        match self {
            Ipv4Mapped::Unused | Ipv4Mapped::Converted => {
                ipv4_mapped_socket_addr(socket_addr).unwrap_or(socket_addr)
            }
            Ipv4Mapped::Kept => socket_addr,
        }
    }
}

/// The IPv4 socket address that an IPv4-mapped IPv6 socket address represents. `None` for all
/// other addresses.
fn ipv4_mapped_socket_addr(socket_addr: SocketAddr) -> Option<SocketAddr> {
    match socket_addr {
        SocketAddr::V6(v6) => {
            let ipv4 = v6.ip().to_ipv4_mapped()?;
            Some(SocketAddr::new(ipv4.into(), v6.port()))
        }
        SocketAddr::V4(_) => None,
    }
}

/// Convenience objects for setting up the recv handler.
pub(crate) struct SocketConfig {
    /// The executor to spawn the tasks.
    pub executor: Box<dyn Executor + Send + Sync>,
    /// Configuration details for the packet filter.
    pub filter_config: FilterConfig,
    /// Type of socket to create.
    pub listen_config: ListenConfig,
    /// If the filter is enabled this sets the default timeout for bans enacted by the filter.
    pub ban_duration: Option<Duration>,
    /// The expected responses reference.
    pub expected_responses: Arc<RwLock<HashMap<SocketAddr, usize>>>,
    /// The local node id used to decrypt messages.
    pub local_node_id: enr::NodeId,
    /// The protocol identity used in sent and received packets.
    pub protocol_identity: ProtocolIdentity,
}

/// Creates the UDP socket and handles the exit futures for the send/recv UDP handlers.
pub(crate) struct Socket {
    pub send: mpsc::Sender<OutboundPacket>,
    pub recv: mpsc::Receiver<RecvPacket>,
    sender_exit: Option<oneshot::Sender<()>>,
    recv_exit: Option<oneshot::Sender<()>>,
}

impl Socket {
    /// This creates and binds a new UDP socket.
    // In general this function can be expanded to handle more advanced socket creation.
    async fn new_socket(socket_addr: &SocketAddr) -> Result<UdpSocket, Error> {
        match socket_addr {
            SocketAddr::V4(ip4) => UdpSocket::bind(ip4).await,
            SocketAddr::V6(ip6) => {
                let socket = Socket2::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
                socket.set_only_v6(true)?;
                socket.set_nonblocking(true)?;
                socket.bind(&SocketAddr::V6(*ip6).into())?;
                UdpSocket::from_std(socket.into())
            }
        }
    }

    /// Creates a UDP socket, spawns a send/recv task and returns the channels.
    /// If this struct is dropped, the send/recv tasks will shutdown.
    /// This needs to be run inside of a tokio executor.
    pub(crate) async fn new(config: SocketConfig) -> Result<Self, Error> {
        let SocketConfig {
            executor,
            filter_config,
            listen_config,
            ban_duration,
            expected_responses,
            local_node_id,
            protocol_identity,
        } = config;

        let ipv4_mapped = Ipv4Mapped::new(&listen_config);

        // For recv socket, intentionally forgetting which socket is the ipv4 and which is the ipv6 one.
        let (first_recv, second_recv, send_ipv4, send_ipv6): (
            Arc<UdpSocket>,
            Option<_>,
            Option<_>,
            Option<_>,
        ) = match listen_config {
            ListenConfig::Ipv4 { ip, port } => {
                let ipv4_socket = Arc::new(Socket::new_socket(&(ip, port).into()).await?);
                (ipv4_socket.clone(), None, Some(ipv4_socket), None)
            }
            ListenConfig::Ipv6 { ip, port } => {
                let ipv6_socket = Arc::new(Socket::new_socket(&(ip, port).into()).await?);
                (ipv6_socket.clone(), None, None, Some(ipv6_socket))
            }
            ListenConfig::DualStack {
                ipv4,
                ipv4_port,
                ipv6,
                ipv6_port,
            } => {
                let ipv4_socket = Arc::new(Socket::new_socket(&(ipv4, ipv4_port).into()).await?);
                let ipv6_socket = Arc::new(Socket::new_socket(&(ipv6, ipv6_port).into()).await?);
                (
                    ipv4_socket.clone(),
                    Some(ipv6_socket.clone()),
                    Some(ipv4_socket),
                    Some(ipv6_socket),
                )
            }
            ListenConfig::FromSockets { ipv4, ipv6 } => {
                // Everything from the `IpMode` to the socket a packet is sent on is derived from
                // which of the two a socket was passed in as, so ensure they are what they claim
                // to be.
                if let Some(v4) = &ipv4
                    && !v4.local_addr()?.is_ipv4()
                {
                    return Err(Error::new(
                        ErrorKind::InvalidInput,
                        "The socket provided for ipv4 is not an IPv4 socket",
                    ));
                }
                if let Some(v6) = &ipv6
                    && !v6.local_addr()?.is_ipv6()
                {
                    return Err(Error::new(
                        ErrorKind::InvalidInput,
                        "The socket provided for ipv6 is not an IPv6 socket",
                    ));
                }

                match (ipv4, ipv6) {
                    (Some(v4), Some(v6)) => (v4.clone(), Some(v6.clone()), Some(v4), Some(v6)),
                    (Some(v4), None) => (v4.clone(), None, Some(v4), None),
                    (None, Some(v6)) => (v6.clone(), None, None, Some(v6)),
                    (None, None) => {
                        return Err(Error::new(
                            ErrorKind::InvalidInput,
                            "At least one socket must be provided",
                        ));
                    }
                }
            }
        };

        // spawn the recv handler
        let recv_config = RecvHandlerConfig {
            filter_config,
            executor: executor.clone(),
            recv: first_recv,
            second_recv,
            local_node_id,
            protocol_identity,
            expected_responses,
            ban_duration,
            ipv4_mapped,
        };

        let (recv, recv_exit) = RecvHandler::spawn(recv_config);
        // spawn the sender handler
        let ipv4_via_ipv6 = ipv4_mapped == Ipv4Mapped::Converted;
        let (send, sender_exit) = SendHandler::spawn(executor, send_ipv4, send_ipv6, ipv4_via_ipv6);

        Ok(Socket {
            send,
            recv,
            sender_exit: Some(sender_exit),
            recv_exit: Some(recv_exit),
        })
    }
}

impl ListenConfig {
    /// If an [`IpAddr`] is known, a ListenConfig can be created based on the version. This will
    /// not create a dual stack configuration.
    pub fn from_ip(ip: IpAddr, port: u16) -> ListenConfig {
        match ip {
            IpAddr::V4(ip) => ListenConfig::Ipv4 { ip, port },
            IpAddr::V6(ip) => ListenConfig::Ipv6 { ip, port },
        }
    }

    /// Allows optional ipv4 and ipv6 addresses to be entered to create a [`ListenConfig`]. If both
    /// are specified a dual-stack configuration will result. This will panic if both parameters
    /// are None.
    pub fn from_two_sockets(
        ipv4: Option<SocketAddrV4>,
        ipv6: Option<SocketAddrV6>,
    ) -> ListenConfig {
        match (ipv4, ipv6) {
            (Some(ipv4), None) => ListenConfig::Ipv4 {
                ip: *ipv4.ip(),
                port: ipv4.port(),
            },
            (None, Some(ipv6)) => ListenConfig::Ipv6 {
                ip: *ipv6.ip(),
                port: ipv6.port(),
            },
            (Some(ipv4), Some(ipv6)) => ListenConfig::DualStack {
                ipv4: *ipv4.ip(),
                ipv4_port: ipv4.port(),
                ipv6: *ipv6.ip(),
                ipv6_port: ipv6.port(),
            },
            (None, None) => panic!("At least one IP address must be entered."),
        }
    }

    // Overrides the ipv4 address and port of ipv4 and dual stack configurations. Ipv6
    // configurations are added ipv4 info making them into dual stack configs.
    /// Sets an ipv4 socket. This will override any past ipv4 configuration and will promote the configuration to dual socket if an ipv6 socket is configured.
    pub fn with_ipv4(self, ip: Ipv4Addr, port: u16) -> ListenConfig {
        match self {
            ListenConfig::Ipv4 { .. } => ListenConfig::Ipv4 { ip, port },
            ListenConfig::Ipv6 {
                ip: ipv6,
                port: ipv6_port,
            } => ListenConfig::DualStack {
                ipv4: ip,
                ipv4_port: port,
                ipv6,
                ipv6_port,
            },
            ListenConfig::DualStack {
                ipv6, ipv6_port, ..
            } => ListenConfig::DualStack {
                ipv4: ip,
                ipv4_port: port,
                ipv6,
                ipv6_port,
            },
            ListenConfig::FromSockets { .. } => {
                panic!(
                    "`with_ipv4` cannot be called on `FromSockets`; sockets are already provided"
                )
            }
        }
    }

    // Overrides the ipv6 address and port of ipv6 and dual stack configurations. Ipv4
    // configurations are added ipv6 info making them into dual stack configs.
    /// Sets an ipv6 socket. This will override any past ipv6 configuration and will promote the configuration to dual socket if an ipv4 socket is configured.
    pub fn with_ipv6(self, ip: Ipv6Addr, port: u16) -> ListenConfig {
        match self {
            ListenConfig::Ipv6 { .. } => ListenConfig::Ipv6 { ip, port },
            ListenConfig::Ipv4 {
                ip: ipv4,
                port: ipv4_port,
            } => ListenConfig::DualStack {
                ipv4,
                ipv4_port,
                ipv6: ip,
                ipv6_port: port,
            },
            ListenConfig::DualStack {
                ipv4, ipv4_port, ..
            } => ListenConfig::DualStack {
                ipv4,
                ipv4_port,
                ipv6: ip,
                ipv6_port: port,
            },
            ListenConfig::FromSockets { .. } => {
                panic!(
                    "`with_ipv6` cannot be called on `FromSockets`; sockets are already provided"
                )
            }
        }
    }
}

impl Default for ListenConfig {
    fn default() -> Self {
        Self::Ipv4 {
            ip: Ipv4Addr::UNSPECIFIED,
            port: 9000,
        }
    }
}

impl From<SocketAddr> for ListenConfig {
    fn from(socket_addr: SocketAddr) -> Self {
        match socket_addr {
            SocketAddr::V4(socket) => ListenConfig::Ipv4 {
                ip: *socket.ip(),
                port: socket.port(),
            },
            SocketAddr::V6(socket) => ListenConfig::Ipv6 {
                ip: *socket.ip(),
                port: socket.port(),
            },
        }
    }
}

impl Drop for Socket {
    // close the send/recv handlers
    fn drop(&mut self) {
        let _ = self
            .sender_exit
            .take()
            .expect("Exit always exists")
            .send(());
        let _ = self.recv_exit.take().expect("Exit always exists").send(());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{TokioExecutor, node_info::NodeAddress, packet::Packet};
    use enr::NodeId;
    use tokio::time::timeout;

    fn socket_config(listen_config: ListenConfig) -> SocketConfig {
        SocketConfig {
            executor: Box::<TokioExecutor>::default(),
            filter_config: FilterConfig {
                enabled: false,
                rate_limiter: None,
                max_nodes_per_ip: None,
                max_bans_per_ip: None,
            },
            listen_config,
            ban_duration: None,
            expected_responses: Default::default(),
            local_node_id: NodeId::random(),
            protocol_identity: Default::default(),
        }
    }

    /// Binds an IPv6 socket that is not restricted to IPv6. Returns `None` if this is not
    /// supported by the host.
    fn dual_stack_socket() -> Option<UdpSocket> {
        let socket = Socket2::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).ok()?;
        socket.set_only_v6(false).ok()?;
        socket.set_nonblocking(true).ok()?;
        let addr = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0));
        socket.bind(&addr.into()).ok()?;
        UdpSocket::from_std(socket.into()).ok()
    }

    /// IPv4 peers of a dual-stack socket are known by their IPv4 address and can be responded to
    /// using it.
    #[tokio::test]
    async fn dual_stack_socket_uses_canonical_ipv4_addresses() {
        let Some(dual_stack) = dual_stack_socket() else {
            tracing::error!("Dual-stack sockets are not supported. Test won't be run.");
            return;
        };
        let local_addr =
            SocketAddr::from((Ipv4Addr::LOCALHOST, dual_stack.local_addr().unwrap().port()));
        let config = socket_config(ListenConfig::FromSockets {
            ipv4: None,
            ipv6: Some(Arc::new(dual_stack)),
        });
        let local_node_id = config.local_node_id;
        let mut socket = Socket::new(config).await.unwrap();

        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let wait = Duration::from_secs(5);

        // The peer is identified by its IPv4 address, not by the mapped one reported by the
        // socket.
        let node_id = NodeId::random();
        let packet = Packet::new_random(&node_id, Default::default()).encode(&local_node_id);
        peer.send_to(&packet, local_addr).await.unwrap();
        match timeout(wait, socket.recv.recv()).await.unwrap().unwrap() {
            RecvPacket::Inbound(inbound) => assert_eq!(inbound.src_address, peer_addr),
            RecvPacket::UnrecognizedFrame(_) => panic!("The packet should be decodable"),
        }

        // Frames for other protocols sharing the socket are reported with the mapped address,
        // which is what the socket knows the peer by.
        peer.send_to(&[0; 64], local_addr).await.unwrap();
        let mapped_peer_addr =
            SocketAddr::from((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), peer_addr.port()));
        match timeout(wait, socket.recv.recv()).await.unwrap().unwrap() {
            RecvPacket::UnrecognizedFrame(frame) => assert_eq!(frame.src_address, mapped_peer_addr),
            RecvPacket::Inbound(_) => panic!("The packet should not be decodable"),
        }

        // The IPv4 address can be used to send packets to the peer.
        let packet = OutboundPacket {
            node_address: NodeAddress::new(peer_addr, node_id),
            packet: Packet::new_random(&node_id, Default::default()),
        };
        socket.send.send(packet).await.ok().unwrap();
        let mut buffer = [0; 1280];
        let (_, from) = timeout(wait, peer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, local_addr);
    }

    /// If there is an IPv4 socket as well, IPv4 peers of a dual-stack socket are known by their
    /// IPv4-mapped address and are responded to through the dual-stack socket.
    #[tokio::test]
    async fn dual_stack_socket_next_to_ipv4_socket_keeps_mapped_addresses() {
        let Some(dual_stack) = dual_stack_socket() else {
            tracing::error!("Dual-stack sockets are not supported. Test won't be run.");
            return;
        };
        let local_addr =
            SocketAddr::from((Ipv4Addr::LOCALHOST, dual_stack.local_addr().unwrap().port()));
        let ipv4 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut socket = Socket::new(socket_config(ListenConfig::FromSockets {
            ipv4: Some(Arc::new(ipv4)),
            ipv6: Some(Arc::new(dual_stack)),
        }))
        .await
        .unwrap();

        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let mapped_peer_addr =
            SocketAddr::from((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), peer_addr.port()));
        let wait = Duration::from_secs(5);

        peer.send_to(&[0; 64], local_addr).await.unwrap();
        match timeout(wait, socket.recv.recv()).await.unwrap().unwrap() {
            RecvPacket::UnrecognizedFrame(frame) => assert_eq!(frame.src_address, mapped_peer_addr),
            RecvPacket::Inbound(_) => panic!("The packet should not be decodable"),
        }

        // The response is sent through the socket the peer contacted.
        let node_id = NodeId::random();
        let packet = OutboundPacket {
            node_address: NodeAddress::new(mapped_peer_addr, node_id),
            packet: Packet::new_random(&node_id, Default::default()),
        };
        socket.send.send(packet).await.ok().unwrap();
        let mut buffer = [0; 1280];
        let (_, from) = timeout(wait, peer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, local_addr);
    }

    #[tokio::test]
    async fn ipv4_mapped_addrs_depend_on_sockets() {
        let ipv4 = || {
            let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            socket.set_nonblocking(true).unwrap();
            Some(Arc::new(UdpSocket::from_std(socket).unwrap()))
        };
        let ipv6_only = || {
            let socket = Socket2::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).ok()?;
            socket.set_only_v6(true).ok()?;
            socket.set_nonblocking(true).ok()?;
            let addr = SocketAddr::from((Ipv6Addr::LOCALHOST, 0));
            socket.bind(&addr.into()).ok()?;
            UdpSocket::from_std(socket.into()).ok().map(Arc::new)
        };
        let from_sockets = |ipv4, ipv6| Ipv4Mapped::new(&ListenConfig::FromSockets { ipv4, ipv6 });

        // The sockets we create are never dual-stack sockets.
        for listen_config in [
            ListenConfig::default(),
            ListenConfig::from_ip(Ipv6Addr::UNSPECIFIED.into(), 9000),
            ListenConfig::default().with_ipv6(Ipv6Addr::UNSPECIFIED, 9000),
        ] {
            assert_eq!(Ipv4Mapped::new(&listen_config), Ipv4Mapped::Unused);
        }

        assert_eq!(from_sockets(ipv4(), None), Ipv4Mapped::Unused);
        if let Some(ipv6_only) = ipv6_only() {
            assert_eq!(
                from_sockets(None, Some(ipv6_only.clone())),
                Ipv4Mapped::Unused
            );
            assert_eq!(from_sockets(ipv4(), Some(ipv6_only)), Ipv4Mapped::Unused);
        } else {
            tracing::error!("IPv6 is not supported. IPv6-only sockets won't be tested.");
        }

        if let Some(dual_stack) = dual_stack_socket().map(Arc::new) {
            assert_eq!(
                from_sockets(None, Some(dual_stack.clone())),
                Ipv4Mapped::Converted
            );
            assert_eq!(from_sockets(ipv4(), Some(dual_stack)), Ipv4Mapped::Kept);
        } else {
            tracing::error!("Dual-stack sockets are not supported. They won't be tested.");
        }
    }

    #[test]
    fn ipv4_mapped_source_addresses() {
        let addr = |addr: &str| addr.parse::<SocketAddr>().unwrap();
        let mapped = addr("[::ffff:192.0.2.1]:9000");

        // An IPv6-only socket does not receive packets from IPv4 hosts.
        assert_eq!(Ipv4Mapped::Unused.source_addr(mapped), None);
        assert_eq!(
            Ipv4Mapped::Converted.source_addr(mapped),
            Some(addr("192.0.2.1:9000"))
        );
        assert_eq!(Ipv4Mapped::Kept.source_addr(mapped), Some(mapped));

        // Other addresses are what they are, including IPv4-compatible ones.
        for ipv4_mapped in [Ipv4Mapped::Unused, Ipv4Mapped::Converted, Ipv4Mapped::Kept] {
            for other in ["192.0.2.1:9000", "[2001:db8::1]:9000", "[::192.0.2.1]:9000"] {
                assert_eq!(ipv4_mapped.source_addr(addr(other)), Some(addr(other)));
            }
        }
    }

    #[test]
    fn ipv4_mapped_contact_addresses() {
        let addr = |addr: &str| addr.parse::<SocketAddr>().unwrap();
        let mapped = addr("[::ffff:192.0.2.1]:9000");

        // The node is contacted on the address its responses are attributed to.
        assert_eq!(
            Ipv4Mapped::Unused.contact_addr(mapped),
            addr("192.0.2.1:9000")
        );
        assert_eq!(
            Ipv4Mapped::Converted.contact_addr(mapped),
            addr("192.0.2.1:9000")
        );
        // The node is contacted through the dual-stack socket rather than the IPv4 socket.
        assert_eq!(Ipv4Mapped::Kept.contact_addr(mapped), mapped);

        // Other addresses are left untouched, including the scope id of link-local ones.
        for ipv4_mapped in [Ipv4Mapped::Unused, Ipv4Mapped::Converted, Ipv4Mapped::Kept] {
            for other in [
                "192.0.2.1:9000",
                "[2001:db8::1]:9000",
                "[fe80::1%2]:9000",
                "[::192.0.2.1]:9000",
            ] {
                assert_eq!(ipv4_mapped.contact_addr(addr(other)), addr(other));
            }
        }
    }

    #[tokio::test]
    async fn provided_sockets_must_match_their_ip_version() {
        let ipv4_socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());

        let result = Socket::new(socket_config(ListenConfig::FromSockets {
            ipv4: None,
            ipv6: Some(ipv4_socket.clone()),
        }))
        .await;
        assert_eq!(result.err().unwrap().kind(), ErrorKind::InvalidInput);

        let result = Socket::new(socket_config(ListenConfig::FromSockets {
            ipv4: Some(ipv4_socket),
            ipv6: None,
        }))
        .await;
        assert!(result.is_ok());
    }
}
