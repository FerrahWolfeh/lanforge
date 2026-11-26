use crate::error::LabError;
use crate::harness::LabHarness;
use crate::netns::NetnsConfig;

#[tokio::test]
async fn test_unprivileged_execution_guards() {
    if !crate::is_root() {
        let netns_res = LabHarness::setup_netns(NetnsConfig::default());
        assert!(matches!(netns_res, Err(LabError::RootRequired(_))));

        let harness = LabHarness::setup_direct().unwrap();
        let ra_res = harness.ra().send_rs_and_await_ra().await;
        assert!(matches!(ra_res, Err(LabError::RootRequired(_))));
    }
}
