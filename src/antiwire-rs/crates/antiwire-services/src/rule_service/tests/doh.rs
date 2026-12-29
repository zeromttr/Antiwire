//! The block on public DNS-over-HTTPS resolvers.

use antiwire_enforce::DohBlock;

use super::{Harness, harness};

fn block() -> DohBlock {
    DohBlock {
        addresses: antiwire_dns::doh_block_targets(),
        port: 443,
    }
}

fn save_doh_blocking(h: &Harness, on: bool) {
    let mut settings = h.store.get_settings().expect("settings");
    settings.doh_blocking_enabled = on;
    h.store.update_settings(&settings).expect("save");
}

/// Installing the saved rules clears everything Antiwire has in the firewall.
#[test]
fn installing_the_saved_rules_installs_the_block_too() {
    let h = harness();
    save_doh_blocking(&h, true);

    h.service.install_saved_rules().expect("install");

    assert_eq!(h.firewall.doh_block(), Some(block()));
}

#[tokio::test]
async fn a_failed_block_is_reported_and_tried_again_until_it_is_installed() {
    let mut h = harness();
    save_doh_blocking(&h, true);
    h.firewall.fail(2, "set DoH block");

    h.service
        .install_saved_rules()
        .expect("the saved rules are enforced without the block");
    let alert = h.alerts.recv().await.expect("alert");
    assert!(alert.message.contains("DNS-over-HTTPS"), "{alert:?}");
    h.service.check_enforcement();
    assert_eq!(h.firewall.doh_block(), None);

    h.service.check_enforcement();
    assert_eq!(h.firewall.doh_block(), Some(block()));
    assert!(
        h.alerts
            .recv()
            .await
            .expect("alert")
            .title
            .contains("restored")
    );
}

#[test]
fn a_disabled_block_is_removed() {
    let h = harness();
    save_doh_blocking(&h, true);
    h.service.apply_doh_setting().expect("block");
    assert_eq!(h.firewall.doh_block(), Some(block()));

    save_doh_blocking(&h, false);
    h.service.apply_doh_setting().expect("no block");

    assert_eq!(h.firewall.doh_block(), None);
}

/// The block is made of firewall rules, which Private Relay compatibility leaves out.
#[test]
fn the_block_is_left_out_while_packet_rules_are_off() {
    let h = harness();
    save_doh_blocking(&h, true);
    h.set_private_relay_compatibility(true);

    h.service.apply_doh_setting().expect("nothing to install");
    h.service.check_enforcement();
    assert_eq!(h.firewall.doh_block(), None);

    h.set_private_relay_compatibility(false);
    assert_eq!(h.firewall.doh_block(), Some(block()));
}
