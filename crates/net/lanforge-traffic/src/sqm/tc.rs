//! SQM queues over rtnetlink: what `tc qdisc`/`tc filter` did, without forking `tc`.

use super::cake::{CakeOptions, SqmDirection, WanFraming, build_cake_args};
use super::ifb::{link_index, resolve_ifb_name, setup_ifb, teardown_ifb};
use futures::StreamExt;
use lanforge_types::network::SqmConfig;
use rtnetlink::packet_core::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_REPLACE, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
};
use rtnetlink::packet_route::RouteNetlinkMessage;
use rtnetlink::packet_route::tc::{
    TcAction, TcActionAttribute, TcActionMirror, TcActionMirrorOption, TcActionOption,
    TcActionType, TcAttribute, TcFilterU32, TcFilterU32Option, TcHandle, TcMessage, TcMirror,
    TcMirrorActionType, TcOption, TcU32Key, TcU32Selector, TcU32SelectorFlags,
};
use tracing::{debug, info, warn};

/// `ETH_P_ALL`: the redirect filter matches every protocol.
const ETH_P_ALL: u16 = 0x0003;
/// The WAN's ingress qdisc handle, `ffff:`.
const INGRESS_HANDLE: TcHandle = TcHandle {
    major: 0xffff,
    minor: 0,
};
const REDIRECT_PRIO: u16 = 10;

/// Applies SQM (CAKE) on the specified WAN interface and an associated IFB device.
pub async fn apply_sqm(
    rt: &rtnetlink::Handle,
    wan_iface: &str,
    cfg: &SqmConfig,
    framing: WanFraming,
) -> Option<String> {
    if !cfg.enabled {
        return None;
    }

    info!(
        wan = %wan_iface,
        download_mbps = cfg.download_mbps,
        upload_mbps = cfg.upload_mbps,
        overhead = ?framing.overhead(cfg.overhead),
        "Applying SQM (CAKE) traffic shaper"
    );

    let Some(wan_index) = link_index(rt, wan_iface).await else {
        warn!(wan = %wan_iface, "WAN interface not found, SQM not applied");
        return None;
    };

    // 1. Egress shaping on the WAN interface
    let egress = build_cake_args(cfg, cfg.upload_mbps, SqmDirection::Egress, framing);
    match fresh_cake(rt, wan_index, &egress).await {
        Ok(()) => debug!(wan = %wan_iface, "Attached CAKE to WAN egress"),
        Err(e) => warn!(wan = %wan_iface, error = %e, "Failed to apply CAKE qdisc to WAN egress"),
    }

    // 2. Ingress shaping via the IFB device
    let ifb_name = resolve_ifb_name(wan_iface, &cfg.ingress_device);
    let ifb_index = setup_ifb(rt, &ifb_name).await?;

    // A stale ingress qdisc (and its filters) from an earlier run goes first.
    let _ = tc_request(rt, del_qdisc(wan_index, TcHandle::INGRESS), 0).await;
    if let Err(e) = tc_request(rt, ingress_qdisc(wan_index), NLM_F_CREATE).await {
        warn!(wan = %wan_iface, error = %e, "Failed to add ingress qdisc handle ffff:");
        return None;
    }
    let redirect = redirect_filter(wan_index, ifb_index);
    if let Err(e) = tc_request(rt, redirect, NLM_F_CREATE | NLM_F_REPLACE).await {
        warn!(wan = %wan_iface, ifb = %ifb_name, error = %e, "Failed to attach mirred redirect filter");
        return None;
    }

    let ingress = build_cake_args(cfg, cfg.download_mbps, SqmDirection::Ingress, framing);
    match fresh_cake(rt, ifb_index, &ingress).await {
        Ok(()) => {
            info!(
                wan = %wan_iface,
                ifb = %ifb_name,
                "Attached CAKE to Ingress IFB mirror successfully"
            );
            Some(ifb_name)
        }
        Err(e) => {
            warn!(ifb = %ifb_name, error = %e, "Failed to attach CAKE to IFB root");
            None
        }
    }
}

/// Removes SQM qdiscs from the WAN interface and destroys the IFB device.
pub async fn clear_sqm(rt: &rtnetlink::Handle, wan_iface: &str, configured_ifb: &str) {
    let ifb_name = resolve_ifb_name(wan_iface, configured_ifb);

    info!(wan = %wan_iface, ifb = %ifb_name, "Clearing SQM queues and IFB mirror");

    // A WAN link that is already gone took its qdiscs with it.
    if let Some(wan_index) = link_index(rt, wan_iface).await {
        for parent in [TcHandle::ROOT, TcHandle::INGRESS] {
            if let Err(e) = tc_request(rt, del_qdisc(wan_index, parent), 0).await {
                debug!(wan = %wan_iface, error = %e, "No qdisc to remove");
            }
        }
    }
    teardown_ifb(rt, &ifb_name).await;
}

/// A root CAKE built from `args` alone. Replacing a live CAKE only changes the options sent, and
/// an option the config turned off is not sent at all (`nat`, `rtt`, overhead, `raw_cake_args`
/// tokens), so the old root goes first and the new one starts from the kernel's defaults.
async fn fresh_cake(rt: &rtnetlink::Handle, index: u32, args: &[String]) -> Result<(), String> {
    let _ = tc_request(rt, del_qdisc(index, TcHandle::ROOT), 0).await;
    replace_cake(rt, index, args).await
}

/// `tc qdisc replace dev <index> root cake <args>`.
async fn replace_cake(rt: &rtnetlink::Handle, index: u32, args: &[String]) -> Result<(), String> {
    let options = CakeOptions::parse(args)?;
    let mut msg = tc_message(index);
    msg.header.parent = TcHandle::ROOT;
    msg.attributes = vec![
        TcAttribute::Kind("cake".to_string()),
        TcAttribute::Options(options.attributes()),
    ];
    let msg = RouteNetlinkMessage::NewQueueDiscipline(msg);
    tc_request(rt, msg, NLM_F_CREATE | NLM_F_REPLACE)
        .await
        .map_err(|e| e.to_string())
}

/// `tc qdisc add dev <index> handle ffff: ingress`.
fn ingress_qdisc(index: u32) -> RouteNetlinkMessage {
    let mut msg = tc_message(index);
    msg.header.parent = TcHandle::INGRESS;
    msg.header.handle = INGRESS_HANDLE;
    msg.attributes = vec![TcAttribute::Kind("ingress".to_string())];
    RouteNetlinkMessage::NewQueueDiscipline(msg)
}

/// `tc qdisc del dev <index> <parent>`.
fn del_qdisc(index: u32, parent: TcHandle) -> RouteNetlinkMessage {
    let mut msg = tc_message(index);
    msg.header.parent = parent;
    RouteNetlinkMessage::DelQueueDiscipline(msg)
}

/// `tc filter replace dev <index> parent ffff: protocol all prio 10 u32 match u32 0 0
/// flowid 1:1 action mirred egress redirect dev <ifb>`.
fn redirect_filter(index: u32, ifb_index: u32) -> RouteNetlinkMessage {
    let mut selector = TcU32Selector::default();
    selector.flags = TcU32SelectorFlags::Terminal;
    selector.nkeys = 1;
    selector.keys = vec![TcU32Key::default()];
    let mut mirror = TcMirror::default();
    mirror.generic.action = TcActionType::Stolen;
    mirror.eaction = TcMirrorActionType::EgressRedir;
    mirror.ifindex = ifb_index;
    let mut action = TcAction::default();
    action.attributes = vec![
        TcActionAttribute::Kind(TcActionMirror::KIND.to_string()),
        TcActionAttribute::Options(vec![TcActionOption::Mirror(TcActionMirrorOption::Parms(
            mirror,
        ))]),
    ];

    let mut msg = tc_message(index);
    msg.header.parent = INGRESS_HANDLE;
    msg.header.info = u32::from(TcHandle {
        major: REDIRECT_PRIO,
        minor: ETH_P_ALL.to_be(),
    });
    msg.attributes = vec![
        TcAttribute::Kind(TcFilterU32::KIND.to_string()),
        TcAttribute::Options(
            [
                TcFilterU32Option::ClassId(TcHandle { major: 1, minor: 1 }),
                TcFilterU32Option::Selector(selector),
                TcFilterU32Option::Action(vec![action]),
            ]
            .map(TcOption::U32)
            .into(),
        ),
    ];
    RouteNetlinkMessage::NewTrafficFilter(msg)
}

fn tc_message(index: u32) -> TcMessage {
    TcMessage::with_index(i32::try_from(index).unwrap_or(i32::MAX))
}

/// Sends `msg` and waits for the kernel's acknowledgement.
async fn tc_request(
    rt: &rtnetlink::Handle,
    msg: RouteNetlinkMessage,
    flags: u16,
) -> Result<(), rtnetlink::Error> {
    let mut req = NetlinkMessage::from(msg);
    req.header.flags = NLM_F_REQUEST | NLM_F_ACK | flags;
    let mut response = rt.clone().request(req)?;
    while let Some(reply) = response.next().await {
        if let NetlinkPayload::Error(e) = reply.payload {
            return Err(rtnetlink::Error::NetlinkError(e));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use lanforge_types::network::{SqmDiffserv, SqmOverhead};
    use std::process::Command;

    fn sh(cmd: &str) -> String {
        let out = Command::new("sh").args(["-c", cmd]).output().unwrap();
        assert!(
            out.status.success(),
            "{cmd}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    /// `tc qdisc show` of `dev`'s root, from its options on (handles and refcounts differ).
    fn root_qdisc(dev: &str) -> String {
        let show = sh(&format!("tc qdisc show dev {dev} root"));
        let (_, options) = show.split_once("refcnt ").unwrap_or(("", &show));
        options
            .split_once(' ')
            .map_or("", |(_, o)| o)
            .trim()
            .to_string()
    }

    /// `tc filter show` of the ingress hook, without the global action index.
    fn ingress_filters(dev: &str) -> String {
        let show = sh(&format!("tc filter show dev {dev} parent ffff:"));
        let mut words = show.split_whitespace();
        let mut kept = Vec::new();
        while let Some(word) = words.next() {
            if word == "index" {
                words.next();
            } else {
                kept.push(word);
            }
        }
        kept.join(" ")
    }

    /// The real entry points against a real kernel, checked against `tc` itself. Needs a network
    /// namespace: `unshare -rn sh -c '<test binary> --ignored sqm_over_netlink_matches_tc'`.
    #[tokio::test]
    #[ignore = "needs a network namespace (unshare -rn)"]
    async fn sqm_over_netlink_matches_tc() {
        sh("ip link add wan type dummy && ip link set wan up");
        sh("ip link add ref type dummy && ip link set ref up");
        sh("ip link add ifbref type ifb && ip link set ifbref up");
        let (conn, rt, _) = rtnetlink::new_connection().unwrap();
        tokio::spawn(conn);
        let wan = link_index(&rt, "wan").await.unwrap();

        // Every CAKE attribute, encoded by us and by `tc`. Replacing changes the live qdisc, so
        // each step also proves that unset options are left alone the way `tc` leaves them.
        for args in [
            "bandwidth 250mbit diffserv4 nat overhead 46 mpu 84 noatm",
            "unlimited besteffort wash ingress rtt 20ms ethernet ether-vlan",
            "bandwidth 1.5gbit diffserv8 dual-dsthost nonat nowash raw ack-filter-aggressive \
             memlimit 32kb fwmark 0x10 lan no-split-gso",
            "bandwidth 10mbit precedence flowblind pppoe-llcsnap autorate-ingress egress",
            "bandwidth 0 diffserv3 triple-isolate docsis split-gso no-ack-filter conservative",
        ] {
            sh(&format!("tc qdisc replace dev ref root cake {args}"));
            let args: Vec<String> = args.split_whitespace().map(String::from).collect();
            replace_cake(&rt, wan, &args).await.unwrap();
            assert_eq!(root_qdisc("wan"), root_qdisc("ref"), "{args:?}");
        }

        let cfg = SqmConfig {
            enabled: true,
            interface: "wan".into(),
            download_mbps: 770,
            upload_mbps: 380,
            overhead: SqmOverhead::Auto,
            diffserv: SqmDiffserv::Diffserv4,
            per_host_isolation: true,
            rtt_ms: None,
            ingress_device: "auto".into(),
            raw_cake_args: Some("ack-filter".into()),
        };
        let cake =
            |rate, direction| build_cake_args(&cfg, rate, direction, WanFraming::Pppoe).join(" ");
        sh("tc qdisc del dev ref root");
        sh(&format!(
            "tc qdisc replace dev ref root cake {}",
            cake(cfg.upload_mbps, SqmDirection::Egress)
        ));
        sh(&format!(
            "tc qdisc replace dev ifbref root cake {}",
            cake(cfg.download_mbps, SqmDirection::Ingress)
        ));
        sh("tc qdisc del dev wan root");

        // A reconnect applies again over the live queues.
        for _ in 0..2 {
            let ifb = apply_sqm(&rt, "wan", &cfg, WanFraming::Pppoe).await;
            assert_eq!(ifb.as_deref(), Some("ifb4wan"));
        }
        assert_eq!(root_qdisc("wan"), root_qdisc("ref"));
        assert_eq!(root_qdisc("ifb4wan"), root_qdisc("ifbref"));
        assert!(sh("ip -br link show ifb4wan").contains("UP"));
        assert!(sh("tc qdisc show dev wan ingress").contains("qdisc ingress ffff:"));
        sh("tc qdisc add dev ref handle ffff: ingress");
        sh(
            "tc filter replace dev ref parent ffff: protocol all prio 10 u32 match u32 0 0 \
            flowid 1:1 action mirred egress redirect dev ifb4wan",
        );
        assert_eq!(ingress_filters("wan"), ingress_filters("ref"));

        // A config change applies in place: options turned off (nat, rtt, overhead, raw tokens)
        // must not survive from the previous queues.
        let plain = SqmConfig {
            overhead: SqmOverhead::None,
            per_host_isolation: false,
            raw_cake_args: None,
            ..cfg.clone()
        };
        let cfg = SqmConfig {
            rtt_ms: Some(45),
            ..cfg
        };
        apply_sqm(&rt, "wan", &cfg, WanFraming::Pppoe).await;
        apply_sqm(&rt, "wan", &plain, WanFraming::Pppoe).await;
        let plain_cake =
            |rate, direction| build_cake_args(&plain, rate, direction, WanFraming::Pppoe).join(" ");
        for (dev, rate, direction) in [
            ("ref", plain.upload_mbps, SqmDirection::Egress),
            ("ifbref", plain.download_mbps, SqmDirection::Ingress),
        ] {
            sh(&format!("tc qdisc del dev {dev} root"));
            sh(&format!(
                "tc qdisc add dev {dev} root cake {}",
                plain_cake(rate, direction)
            ));
        }
        assert_eq!(root_qdisc("wan"), root_qdisc("ref"));
        assert_eq!(root_qdisc("ifb4wan"), root_qdisc("ifbref"));

        clear_sqm(&rt, "wan", "auto").await;
        assert!(!sh("tc qdisc show dev wan").contains("cake"));
        assert!(!sh("tc qdisc show dev wan").contains("ingress"));
        assert!(link_index(&rt, "ifb4wan").await.is_none());
        // Clearing again (WAN already bare, IFB gone) is quiet.
        clear_sqm(&rt, "wan", "auto").await;
    }
}
