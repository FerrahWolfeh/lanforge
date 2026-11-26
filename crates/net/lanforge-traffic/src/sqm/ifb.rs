use futures::TryStreamExt;
use rtnetlink::{LinkIfb, LinkUnspec};
use std::io::ErrorKind;
use tracing::{debug, warn};

/// Derives a clean, standard Linux IFB device name (max 15 characters).
#[must_use]
pub fn resolve_ifb_name(iface: &str, configured: &str) -> String {
    let trimmed = configured.trim();
    if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("auto") {
        return trimmed.to_string();
    }

    let mut candidate = format!("ifb4{iface}");
    if let Some((idx, _)) = candidate.char_indices().nth(15) {
        candidate.truncate(idx);
    }
    candidate
}

/// Creates `ifb_name` if missing and brings it up; returns its interface index.
///
/// Creating the link autoloads the `ifb` module (systemd's `modprobe.d` sets `numifbs=0`, so no
/// stray `ifb0`/`ifb1` appear); failures are logged here.
pub async fn setup_ifb(rt: &rtnetlink::Handle, ifb_name: &str) -> Option<u32> {
    if let Err(e) = rt
        .link()
        .add(LinkIfb::new(ifb_name).build())
        .execute()
        .await
        && !matches!(&e, rtnetlink::Error::NetlinkError(m) if m.to_io().kind() == ErrorKind::AlreadyExists)
    {
        warn!(ifb = %ifb_name, error = %e, "Failed to create the IFB device");
        return None;
    }
    let index = link_index(rt, ifb_name).await?;
    if let Err(e) = rt
        .link()
        .set(LinkUnspec::new_with_index(index).up().build())
        .execute()
        .await
    {
        warn!(ifb = %ifb_name, error = %e, "Failed to bring the IFB device up");
        return None;
    }
    debug!(ifb = %ifb_name, "IFB device is up");
    Some(index)
}

/// Deletes `ifb_name` (its qdisc goes with it); a missing device is fine.
pub async fn teardown_ifb(rt: &rtnetlink::Handle, ifb_name: &str) {
    let Some(index) = link_index(rt, ifb_name).await else {
        return;
    };
    match rt.link().del(index).execute().await {
        Ok(()) => debug!(ifb = %ifb_name, "Removed IFB device"),
        Err(e) => debug!(ifb = %ifb_name, error = %e, "Could not remove IFB device"),
    }
}

/// The interface index of `name`, if the link exists.
pub(crate) async fn link_index(rt: &rtnetlink::Handle, name: &str) -> Option<u32> {
    let links = rt.link().get().match_name(name.to_string()).execute();
    match Box::pin(links).try_next().await {
        Ok(link) => link.map(|l| l.header.index),
        Err(e) => {
            debug!(dev = %name, error = %e, "Link lookup failed");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_ifb_name() {
        assert_eq!(resolve_ifb_name("ppp0", "auto"), "ifb4ppp0");
        assert_eq!(resolve_ifb_name("wan0", ""), "ifb4wan0");
        assert_eq!(resolve_ifb_name("eth1", "custom-ifb"), "custom-ifb");
        assert_eq!(resolve_ifb_name("verylonginterfacename", "auto").len(), 15);
    }
}
