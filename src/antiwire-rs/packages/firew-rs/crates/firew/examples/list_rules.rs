//! List the rules owned by one manager and application.
//! Opening a backend may initialize its native chains or anchors.

use firew_rs::{Firewall, RuleFilter};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let (Some(manager), Some(app), None) = (args.next(), args.next(), args.next()) else {
        return Err("usage: list_rules <manager> <application>".into());
    };
    let mut firewall = Firewall::builder()
        .name_prefix(manager)
        .application_name(app)
        .build()?;
    println!("Backend: {}", firewall.backend_name());
    for (id, rule) in firewall.list_rules(&RuleFilter::new())? {
        println!("{} {:?} {:?}", id.key(), rule.action(), rule.direction());
    }
    firewall.close()?;
    Ok(())
}
