# firew-rs

`firew-rs` 1.0 is a strict, cross-platform native firewall library for Windows,
Linux, and macOS. A rule is either represented exactly by the selected backend or
rejected before native mutation with a structured capability error.

## Rule model

- `RuleKey` is the stable identity: 1–32 ASCII letters, digits, `_`, or `-`.
- Matcher alternatives within one field are ORed; populated fields are ANDed.
- `Direction::Both` requires complete inbound and outbound representations.
- Ports require TCP or UDP, are nonzero, and use validated inclusive ranges.
- Rules may expand to at most 256 native rows.
- Optional labels are display-only metadata and do not affect equality or
  reconciliation.
- An outbound rule can exempt one local sender with `RuleBuilder::exempt`: the rule leaves
  that sender's traffic alone. The Unix backends support socket owners. nftables
  can also match the socket mark directly, independently of changes to packet marks.
  A socket mark alone does not authenticate an application. On Linux 5.17 and newer,
  processes with `CAP_NET_RAW` can set it too. PF reserves UID 2147483647 for unknown
  ownership and rejects that value and higher IDs here. Loading a PF anchor preserves
  existing connection states.
- On Windows a block on an application wins over every allow rule of the same manager, also
  over one that matches the traffic more closely.
- DNS names are normalized lowercase ASCII hostnames. Domain-backed rules require
  memory mode because persistent DNS intent needs a separate long-running agent.

Backend preflight returns `ErrorKind::UnsupportedMatcher` or
`ErrorKind::UnsupportedOperation` when a native firewall cannot represent a field
or action exactly. Matchers are never silently discarded.

The current 1.0 backend capability boundary is intentionally conservative:

| Backend | Exact portable coverage | Preflight exclusions |
|---|---|---|
| nftables | local/remote addresses and ports, alternatives, both directions, numeric protocols, allow/drop/reject, an exempt user or socket mark | application path, package SID, other exemptions |
| iptables | IPv4 local/remote addresses and ports, alternatives, both directions, numeric protocols, allow/drop/reject, an exempt user | IPv6, zero-prefix ipset entries, application path, package SID, other exemptions |
| INetFw | local/remote alternatives, both directions, numeric protocols, application path, package SID | reject, exemptions |
| WFP | remote addresses, one remote port or port range, both directions, numeric protocols, application path | local endpoints, multiple remote ports, package SID, reject, exemptions |
| PF | local/remote addresses and ports, alternatives, both directions, allow/drop/return-style reject, an exempt user for TCP and UDP | application path, package SID, custom protocol numbers, other exemptions |

A caller can ask before it builds a rule: `Firewall::supports_ipv6()` is false on the
iptables backend, and `APPLICATION_MATCHERS_SUPPORTED` is true only on Windows, where the
application path and package SID matchers exist.

On Linux, removing every rule of a manager (`remove_all_rules`, or closing in memory mode)
also removes its two chains and, with iptables, the jumps to them, so a manager without rules
has nothing in the packet path. They come back with the next rule. The `firew_rs` nftables
table is shared by every manager on the host and stays.

## Quick start

Use Rust 1.90 or newer. From a neighboring project, point Cargo at the
facade crate and adjust the relative path to your checkout.

```toml
[dependencies]
firew-rs = { path = "../firew-rs/crates/firew" }
```

The default features select the native backend for your build target.
Async adapters are opt-in. A firewall starts its DNS refresh thread only
when you first use a domain rule.

```rust
use firew_rs::{Action, Direction, Firewall, Rule};

let mut firewall = Firewall::builder()
    .name_prefix("myapp")
    .application_name("daemon")
    .memory_mode(true)
    .build()?;

let rule = Rule::builder("block-bad", Action::Block, Direction::Outbound)
    .remote_address("203.0.113.1/32".parse()?)
    .build()?;

let id = firewall.add_rule(rule)?;
firewall.remove_rule(&id)?;
firewall.close()?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

Manager and application names are limited to 64 bytes. Memory mode is opt-in:
explicit `close` removes its managed rules. Persistent-mode rules survive `close`
and owner drop.

### Ownership and verdicts

- The manager and application names are the owner's identity. Every owner opened
  with the same pair shares one namespace, and memory-mode `close` or drop removes
  every rule in that namespace, including rules another owner with the same names
  installed. Give a short-lived helper its own application name.
- `Action::Allow` is a terminal accept placed ahead of the host's own filtering on
  Linux (an `iptables` chain jumped to first, an `nftables` base chain at priority
  0) and macOS (`pass quick`). It therefore bypasses deny policy that `ufw`,
  `firewalld`, or the rest of the PF ruleset applies later. On Windows, Windows
  Firewall and WFP arbitration let a block elsewhere still win over an allow.

## Native reconciliation

Native enumeration is the source of actual state across all supported backends:
`INetFw` COM enumeration and WFP filter enumeration on Windows, `nft -j list table`
and `iptables -S` / `ipset list` on Linux, and `pfctl` anchor/table queries on
macOS. Supply desired state after a restart with:

```rust,no_run
# use firew_rs::{Firewall, Rule};
# fn apply(firewall: &mut Firewall, desired: &[Rule]) -> Result<(), firew_rs::Error> {
let report = firewall.reconcile(desired)?;
for item in &report.items {
    println!("{}: {:?}", item.key, item.status);
}
// `Ok` means every change was attempted, not that every change succeeded.
report.into_result()?;
# Ok(())
# }
```

Reconciliation validates and resolves the complete desired set before mutation,
creates missing rules, replaces changed rules, and removes only objects recovered
from the library-owned native container. A failure to change one rule does not
stop the others; it is reported as `ReconcileStatus::Error` in the report, which
`has_errors` and `into_result` surface.

A failure to read native state is always an error, never an empty or remembered
listing: no backend mutates from a picture it could not confirm.

## Health monitoring

`spawn_health_monitor` re-checks native state on an interval and, with
`auto_repair`, reinstalls registered rules that are missing or were modified.
It deletes owned rules absent from the registry only after the caller has
declared the complete desired set with `reconcile` or `remove_all_rules`.
`add_rule`, `update_rule`, `remove_rule`, and bulk requests are incremental and
never make the monitor treat other rules in the namespace, such as ones recovered
from a persistent owner, as extras.

## Bulk execution

`BulkRequest` uses an explicit `TransactionMode`:

- `Sequential`: continue independent items after failures.
- `PreferNative`: use a native transaction when supported, otherwise report
  sequential best effort.
- `RequireNative`: reject before mutation when the backend has no native
  transaction.

`BulkExecution` reports actual atomicity and a typed result for every original
operation/item index. Evaluation order is delete, update, create, then read;
results are returned in caller order.

If a commit applies only part of a batch, the request returns
`ErrorKind::PartialMutation`. A failed rollback returns `ErrorKind::RollbackFailed`.
In either case, the library restores the previous desired state and tries to
rebuild its native references from a fresh listing. If that read also fails,
the cached references may be stale. Check the live rules before retrying.

Read-only PF transactions leave both anchors untouched. On Linux, iptables
stages replacement address sets separately. Address-only updates swap set
contents in place to preserve rule order. Changes spanning multiple iptables
rows remain sequential.

## Async adapters

Enable exactly the runtime features you use. Adapters consume the synchronous
owner so it cannot close shared state underneath async work:

```rust,no_run
# use firew_rs::Firewall;
# async fn example() -> Result<(), firew_rs::Error> {
let firewall = Firewall::builder().name_prefix("service").build()?;
let firewall = firewall.into_tokio();
firewall.close().await?;
# Ok(())
# }
```

The equivalent adapter for smol is `into_smol`. Each uses its own runtime's blocking
facility and exposes ordinary method names such as `add_rule`.

## Privileges and testing

| OS | Native backend | Requirement |
|---|---|---|
| Linux | nftables, with iptables fallback | `CAP_NET_ADMIN` or root |
| Windows | INetFw, with WFP fallback | Administrator |
| macOS | PF anchor | root, PF already enabled and `/sbin/pfctl` available |

From the firew-rs workspace, build the example without touching the firewall.
Running it with a manager and application name lists that namespace's rules.
Opening the backend can create native chains or anchors.

```bash
cargo build --release --example list_rules
```

The workspace release profile uses a single codegen unit and optimizes
backends for size. Applications using firew as a dependency control these
settings in their own workspace. Measure the linked executable for your
target before adopting this profile.

Run the offline checks from the same directory.

```bash
./scripts/run-offline-tests.sh
cargo check --manifest-path crates/firew/Cargo.toml
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

Live tests are ignored by default. They require the privileges listed above
and modify native rules in test namespaces.

## License

firew is distributed under the [MIT License](LICENSE).
