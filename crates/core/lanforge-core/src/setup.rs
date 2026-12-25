//! First-run setup: what the setup request and the waiting daemon share.

use tokio::sync::Notify;

/// The daemon has no configuration file and waits for setup.
///
/// Registered in the context (`provide_shared`) only during that wait, so its presence is what
/// "not set up yet" means to a request handler.
#[derive(Debug, Default)]
pub struct PendingSetup {
    finished: Notify,
}

impl PendingSetup {
    /// The configuration file is written: the daemon can start its services.
    pub fn finish(&self) {
        // Stores a permit, so it is not lost if nobody waits yet.
        self.finished.notify_one();
    }

    /// Resolves once [`Self::finish`] was called. For one waiter.
    pub async fn finished(&self) {
        self.finished.notified().await;
    }
}
