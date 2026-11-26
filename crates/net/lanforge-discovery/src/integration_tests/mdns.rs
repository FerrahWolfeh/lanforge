use crate::mdns::{MdnsConfig, MdnsProber};
use lanforge_core::bus::EventBus;
use lanforge_core::context::LanforgeContext;
use lanforge_core::context::state::State;
use lanforge_core::error::CoreError;
use lanforge_core::service::{AsyncService, ServiceCommand, ServiceHandle};
use lanforge_dns_wire::{WireDecoder, WireEncoder};
use lanforge_transport::{InertHandle, UdpTransport};
use lanforge_types::device::{DeviceClass, DeviceStatus};
use lanforge_types::identifiers::MacAddr;
use lanforge_types::network::{DnsClass, DnsMessage, DnsRData, DnsRecord, DnsRecordType};
use lanforge_types::system::{ServiceId, ServiceState};
use lanforge_types::update::DeviceUpdate;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

const MDNS_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
const WAIT: Duration = Duration::from_secs(2);

fn context() -> LanforgeContext {
    LanforgeContext::new(Arc::new(EventBus::new()), State::new(), None)
}

/// A running prober: its command channel and task.
struct Running {
    cmd: mpsc::Sender<ServiceCommand>,
    task: JoinHandle<Result<(), CoreError>>,
}

impl Running {
    async fn stop(self) {
        self.cmd.send(ServiceCommand::Stop).await.expect("command");
        timeout(WAIT, self.task)
            .await
            .expect("serve returns on Stop")
            .expect("task")
            .expect("serve");
    }
}

async fn start(ctx: &LanforgeContext, mut prober: MdnsProber) -> Running {
    let (cmd, rx) = mpsc::channel(4);
    let h = ServiceHandle::with_command_channel(ServiceId::Mdns, ctx.clone(), rx);
    let c = ctx.clone();
    let task = tokio::spawn(async move { prober.serve(&c, &h).await });
    for _ in 0..200 {
        if ctx.get_service_state(ServiceId::Mdns) == ServiceState::Online {
            return Running { cmd, task };
        }
        sleep(Duration::from_millis(10)).await;
    }
    panic!("mDNS did not come online");
}

/// The questions of the next query the prober sends, with its destination.
async fn next_query(
    handle: &InertHandle<SocketAddr>,
) -> (Vec<(String, DnsRecordType)>, SocketAddr) {
    let (bytes, to) = timeout(WAIT, handle.recv_reply())
        .await
        .expect("a query is sent")
        .expect("channel open");
    let msg = WireDecoder::new(&bytes)
        .decode_message()
        .expect("valid DNS");
    assert!(!msg.header.qr, "a query");
    let questions = msg
        .questions
        .iter()
        .map(|q| (q.name.to_string(), q.qtype))
        .collect();
    (questions, to)
}

fn answer(records: Vec<DnsRecord>) -> Vec<u8> {
    let mut msg = DnsMessage::new();
    msg.header.qr = true;
    msg.header.aa = true;
    msg.header.ancount = u16::try_from(records.len()).expect("few records");
    msg.answers = records;
    WireEncoder::new().encode_message(&msg)
}

fn ptr(name: &str, target: &str) -> DnsRecord {
    DnsRecord {
        name: Arc::from(name),
        rtype: DnsRecordType::PTR,
        rclass: DnsClass::IN,
        ttl: 120,
        rdata: DnsRData::PTR(Arc::from(target)),
    }
}

/// On start the prober asks the DNS-SD meta-query (RFC 6763 §9) on both groups, and a
/// responder's list of service types classifies its device.
#[tokio::test]
async fn meta_query_answers_classify_the_device() {
    let ctx = context();
    let mac = MacAddr([0x02, 0, 0, 0, 0, 0x31]);
    let ip = Ipv4Addr::new(192, 168, 3, 31);
    let _ = ctx.apply(DeviceUpdate::ArpSeen {
        mac,
        ip,
        is_active: true,
    });

    let (handle, transport) = UdpTransport::inert();
    let running = start(
        &ctx,
        MdnsProber::with_transport(MdnsConfig::default(), transport),
    )
    .await;

    let meta = (
        "_services._dns-sd._udp.local".to_string(),
        DnsRecordType::PTR,
    );
    let (q4, to4) = next_query(&handle).await;
    let (q6, to6) = next_query(&handle).await;
    assert_eq!(
        (q4, to4),
        (vec![meta.clone()], SocketAddr::from((MDNS_V4, 5353)))
    );
    assert_eq!((q6, to6), (vec![meta], SocketAddr::from((MDNS_V6, 5353))));

    handle
        .inject(
            answer(vec![ptr("_services._dns-sd._udp.local", "_ipp._tcp.local")]),
            SocketAddr::from((ip, 5353)),
        )
        .await;
    for _ in 0..100 {
        if ctx
            .get_device(&mac)
            .is_some_and(|d| d.class == DeviceClass::Printer)
        {
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    let dev = ctx.get_device(&mac).expect("device");
    assert_eq!(dev.class, DeviceClass::Printer);
    assert!(
        dev.hostname.name.is_empty(),
        "a service type is not a hostname"
    );

    running.stop().await;
}

/// A config whose meta-query does not come back during a test.
fn quiet_meta() -> MdnsConfig {
    MdnsConfig {
        probe_interval: 30 * 24 * 3600,
        ..MdnsConfig::default()
    }
}

/// Starts a prober on an inert transport and swallows its two start-up meta-queries.
async fn start_inert(ctx: &LanforgeContext) -> (InertHandle<SocketAddr>, Running) {
    let (handle, transport) = UdpTransport::inert();
    let running = start(ctx, MdnsProber::with_transport(quiet_meta(), transport)).await;
    for _ in 0..2 {
        let (q, _) = next_query(&handle).await;
        assert_eq!(q[0].0, "_services._dns-sd._udp.local");
    }
    (handle, running)
}

fn reverse_query(name: &str) -> Vec<(String, DnsRecordType)> {
    vec![(name.to_string(), DnsRecordType::PTR)]
}

/// The next query, if one is sent within `within`.
async fn query_within(
    handle: &InertHandle<SocketAddr>,
    within: Duration,
) -> Option<(Vec<(String, DnsRecordType)>, SocketAddr)> {
    match timeout(within, handle.recv_reply()).await {
        Ok(Some((bytes, to))) => {
            let msg = WireDecoder::new(&bytes)
                .decode_message()
                .expect("valid DNS");
            let q = msg
                .questions
                .iter()
                .map(|q| (q.name.to_string(), q.qtype))
                .collect();
            Some((q, to))
        }
        _ => None,
    }
}

async fn hostname_of(ctx: &LanforgeContext, mac: MacAddr) -> String {
    for _ in 0..100 {
        let name = ctx
            .get_device(&mac)
            .map_or_else(String::new, |d| d.hostname.name.clone());
        if !name.is_empty() {
            return name;
        }
        sleep(Duration::from_millis(10)).await;
    }
    String::new()
}

/// Devices known without a name are asked for the name of their address by reverse mDNS (RFC
/// 6762 §4), IPv4 on the IPv4 group and IPv6-only ones by nibble name on the IPv6 group; their
/// answers name them and they are not asked again. A device that already has a name (DHCP) is
/// never asked. Before, nothing ever sent this query (the box's capture showed lanforge silent
/// while the AP asked the Echo's name).
#[tokio::test(start_paused = true)]
async fn unnamed_devices_are_asked_for_their_name_once() {
    let ctx = context();
    let mac4 = MacAddr([0x02, 0, 0, 0, 0, 0x32]);
    let ip4 = Ipv4Addr::new(192, 168, 1, 32);
    let _ = ctx.apply(DeviceUpdate::ArpSeen {
        mac: mac4,
        ip: ip4,
        is_active: true,
    });
    let named = MacAddr([0x02, 0, 0, 0, 0, 0x34]);
    let _ = ctx.apply(DeviceUpdate::ArpSeen {
        mac: named,
        ip: Ipv4Addr::new(192, 168, 1, 34),
        is_active: true,
    });
    let _ = ctx.apply(DeviceUpdate::DhcpHostnameHint {
        mac: named,
        hostname: "laptop".to_string(),
    });
    let mac6 = MacAddr([0x02, 0, 0, 0, 0, 0x35]);
    let ip6: Ipv6Addr = "fd00::1:2".parse().expect("address");
    let _ = ctx.apply(DeviceUpdate::NdpSeen {
        mac: mac6,
        ip: ip6,
        is_active: true,
    });
    let (handle, running) = start_inert(&ctx).await;

    let mut asked = Vec::new();
    while let Some(query) = query_within(&handle, Duration::from_secs(10)).await {
        asked.push(query);
        if asked.len() == 2 {
            break;
        }
    }
    asked.sort_by_key(|(_, to)| *to);
    assert_eq!(
        asked,
        vec![
            (
                reverse_query("32.1.168.192.in-addr.arpa"),
                SocketAddr::from((MDNS_V4, 5353))
            ),
            (
                reverse_query(
                    "2.0.0.0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa"
                ),
                SocketAddr::from((MDNS_V6, 5353))
            ),
        ],
        "only the two unnamed devices are asked"
    );

    handle
        .inject(
            answer(vec![ptr("32.1.168.192.in-addr.arpa", "echo-dot.local.")]),
            SocketAddr::from((ip4, 5353)),
        )
        .await;
    handle
        .inject(
            answer(vec![ptr(
                "2.0.0.0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa",
                "pixel.local.",
            )]),
            SocketAddr::from((ip6, 5353)),
        )
        .await;
    assert_eq!(hostname_of(&ctx, mac4).await, "echo-dot");
    assert_eq!(hostname_of(&ctx, mac6).await, "pixel");

    assert_eq!(
        query_within(&handle, Duration::from_hours(3)).await,
        None,
        "named devices are not asked again"
    );
    running.stop().await;
}

/// A device that shows up while the prober runs is asked within seconds; while it stays silent
/// the queries back off (1 min, 10 min, then hourly), never faster.
#[tokio::test(start_paused = true)]
async fn new_device_is_asked_with_back_off() {
    let ctx = context();
    let (handle, running) = start_inert(&ctx).await;

    let mac = MacAddr([0x02, 0, 0, 0, 0, 0x33]);
    let _ = ctx.apply(DeviceUpdate::ArpSeen {
        mac,
        ip: Ipv4Addr::new(192, 168, 1, 33),
        is_active: true,
    });
    let expected = reverse_query("33.1.168.192.in-addr.arpa");

    let mut last = Instant::now();
    let mut gaps = Vec::new();
    for _ in 0..5 {
        let (q, _) = query_within(&handle, Duration::from_hours(2))
            .await
            .expect("asked again");
        assert_eq!(q, expected);
        let now = Instant::now();
        gaps.push((now - last).as_secs());
        last = now;
        // Keep the device online, as its own traffic would.
        let _ = ctx.apply(DeviceUpdate::ArpSeen {
            mac,
            ip: Ipv4Addr::new(192, 168, 1, 33),
            is_active: true,
        });
    }
    assert_eq!(gaps, vec![2, 60, 600, 3600, 3600]);
    running.stop().await;
}

/// An unnamed device that is offline is not looked at while it stays away (the prober woke every
/// minute for it, indefinitely), and is asked as soon as it is back.
#[tokio::test(start_paused = true)]
async fn an_offline_device_is_asked_once_it_is_back_not_polled() {
    use std::future::{Future, poll_fn};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let ctx = context();
    let mac = MacAddr([0x02, 0, 0, 0, 0, 0x36]);
    let ip = Ipv4Addr::new(192, 168, 1, 36);
    let _ = ctx.apply(DeviceUpdate::ArpSeen {
        mac,
        ip,
        is_active: false,
    });
    assert_eq!(
        ctx.get_device(&mac).map(|d| d.status),
        Some(DeviceStatus::Offline)
    );

    let (handle, transport) = UdpTransport::inert();
    let mut prober = MdnsProber::with_transport(quiet_meta(), transport);
    let (cmd, rx) = mpsc::channel(4);
    let h = ServiceHandle::with_command_channel(ServiceId::Mdns, ctx.clone(), rx);
    let c = ctx.clone();
    let mut serve = Box::pin(async move { prober.serve(&c, &h).await });
    let polls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&polls);
    let task = tokio::spawn(poll_fn(move |cx| {
        counter.fetch_add(1, Ordering::Relaxed);
        serve.as_mut().poll(cx)
    }));
    for _ in 0..2 {
        let (q, _) = next_query(&handle).await;
        assert_eq!(q[0].0, "_services._dns-sd._udp.local");
    }

    let before = polls.load(Ordering::Relaxed);
    assert_eq!(query_within(&handle, Duration::from_hours(1)).await, None);
    let idle = polls.load(Ordering::Relaxed) - before;
    assert!(
        idle <= 3,
        "woke {idle} times in an hour for an offline device"
    );

    let _ = ctx.apply(DeviceUpdate::ArpSeen {
        mac,
        ip,
        is_active: true,
    });
    let (q, _) = query_within(&handle, Duration::from_secs(5))
        .await
        .expect("asked once back");
    assert_eq!(q, reverse_query("36.1.168.192.in-addr.arpa"));

    Running { cmd, task }.stop().await;
}

/// An answer names the device its reverse name belongs to, not whoever sent it. A Bonjour Sleep
/// Proxy answers the reverse query of a sleeping host from its own address: that answer names
/// neither the proxy nor its address. An IPv6 answer comes from the responder's link-local
/// address; a reverse name of another of its addresses still names it.
#[tokio::test(start_paused = true)]
async fn answers_name_the_device_of_the_reverse_name() {
    let ctx = context();
    let proxy = MacAddr([0x02, 0, 0, 0, 0, 0x41]);
    let proxy_ip = Ipv4Addr::new(192, 168, 1, 41);
    let _ = ctx.apply(DeviceUpdate::ArpSeen {
        mac: proxy,
        ip: proxy_ip,
        is_active: true,
    });
    let v6 = MacAddr([0x02, 0, 0, 0, 0, 0x42]);
    let ula: Ipv6Addr = "fd00::42".parse().expect("address");
    let link_local: Ipv6Addr = "fe80::42".parse().expect("address");
    for ip in [ula, link_local] {
        let _ = ctx.apply(DeviceUpdate::NdpSeen {
            mac: v6,
            ip,
            is_active: true,
        });
    }
    let (handle, running) = start_inert(&ctx).await;

    handle
        .inject(
            answer(vec![ptr("40.1.168.192.in-addr.arpa", "macbook.local.")]),
            SocketAddr::from((proxy_ip, 5353)),
        )
        .await;
    let name = "2.4.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa";
    handle
        .inject(
            answer(vec![ptr(name, "pixel.local.")]),
            SocketAddr::from((link_local, 5353)),
        )
        .await;
    // The proxy's own answer, sent after, is applied: the first one was handled before it.
    handle
        .inject(
            answer(vec![ptr("41.1.168.192.in-addr.arpa", "apple-tv.local.")]),
            SocketAddr::from((proxy_ip, 5353)),
        )
        .await;
    assert_eq!(hostname_of(&ctx, v6).await, "pixel");
    assert_eq!(hostname_of(&ctx, proxy).await, "apple-tv");
    let transient = ctx
        .get_transient_host(&IpAddr::V4(proxy_ip))
        .expect("transient host");
    assert_eq!(transient.hostname.name, "apple-tv");
    running.stop().await;
}

fn sh(cmd: &str) {
    let ok = Command::new("sh")
        .args(["-c", cmd])
        .status()
        .is_ok_and(|s| s.success());
    assert!(ok, "`{cmd}` failed");
}

/// UDP sockets bound to port 5353 (`/proc/net/udp{,6}`, local port `14E9`).
fn sockets_on_5353() -> usize {
    ["/proc/net/udp", "/proc/net/udp6"]
        .iter()
        .map(|p| {
            fs::read_to_string(p)
                .unwrap_or_default()
                .lines()
                .filter(|l| {
                    l.split_whitespace()
                        .nth(1)
                        .is_some_and(|local| local.ends_with(":14E9"))
                })
                .count()
        })
        .sum()
}

/// Stopping the prober closes its sockets: a service restart must not leave a listener on 5353
/// (with `SO_REUSEPORT` a leftover one could take the answers). The old prober's blocking
/// listener threads held their sockets until the whole daemon stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a network namespace: unshare -rn <test binary> --ignored mdns_stop"]
async fn mdns_stop_closes_its_sockets() {
    sh("sysctl -qw net.ipv6.conf.default.accept_dad=0");
    sh("ip link add lfl0 type veth peer name lfl1");
    sh("for l in lo lfl0 lfl1; do ip link set $l up; done");
    sh("ip addr add 10.1.0.1/24 dev lfl0 && ip addr add 10.1.0.2/24 dev lfl1");

    let ctx = context();
    ctx.set_target_interface_name("lfl0".to_string());
    assert_eq!(sockets_on_5353(), 0);

    for round in 0..3 {
        let running = start(&ctx, MdnsProber::new(MdnsConfig::default())).await;
        assert!(
            sockets_on_5353() > 0,
            "round {round}: the prober listens on 5353"
        );
        running.stop().await;
        assert_eq!(
            sockets_on_5353(),
            0,
            "round {round}: a stopped prober keeps no socket on 5353"
        );
    }
    assert!(ctx.is_running(), "only the service stopped, not the daemon");
}
