# Upstream Tracking

This repository is a Rust implementation of the Python LXMF project.

The current upstream reference baseline is:

- Project: LXMF
- Repository: `git@github.com:markqvist/LXMF.git`
- Local checkout used: `~/LXMF`
- Branch: `origin/master`
- Commit: `7dfc8353541f46e1c5aceab4849136dc28bb7855`
- Describe: `1.3.1`
- Commit date: `2026-11-17T17:22:05+01:00`
- Subject: `Todo comment`

The previous major review baseline was `8499729024a4cddfceb47ca07188bb5b1d11d179`
(`0.9.6`). The upstream range
`8499729024a4cddfceb47ca07188bb5b1d11d179..fab12ad9bf9f997797034950f289fe41a79dcf5a`
contains 35 commits and has been reviewed. Applicable behavior has been ported,
and non-applicable Python packaging, Makefile, build-script, and upstream README
changes have been explicitly closed out. The first `0.9.6..0.9.8` segment was reviewed and
ported with the following local commits:

- `1a6b87c` Track LXMF upstream 727830c
- `db814ee` Track LXMF upstream 4ecbdb3
- `3eeebe1` Track LXMF upstream 9d413c0
- `337bc8c` Track LXMF upstream ad616fc
- `c90d1e6` Track LXMF upstream f9967db
- `d965900` Port LXMF propagated send precondition
- `1cb921d` Track LXMF upstream 25b7fcf
- `0bf2bce` Port LXMF display name normalization
- `a4cdee2` Track LXMF upstream 2c4dfdd
- `7e6598b` Track LXMF upstream 6a00d82
- `fe449e4` Port LXMF propagation announce wakeup
- `fd9cd7d` Cover LXMF stamper cancellation lifecycle
- `794cab7` Track LXMF upstream 0.9.8

Additional upstream commits after `7b0e7028321180a03713c5e71a34cb0d8ef99d13`
were reviewed as follows:

- `29c7917` and `b415a13`: Python Makefile release/upload tooling; no Rust
  port action.
- `7f0e262`, `d6ec051`, and `1bef747`: ported by Rust commit
  `97db2b2a4a12e89a89fe64986878b533a8516170` as atomic propagation-store
  writes.
- `84613f8` and `dffbf4d`: Python version and RNS dependency metadata; kept as
  dependency-parity context, no direct Rust code change.
- `764758d`: ported by Rust commit
  `7950c58d1e20221c825d76a2e953c808b6a15bce`, adding reply, reaction,
  comment, and continuation field constants plus dict indices to
  `lxmf-core/src/constants.rs`.
- `b53a3ce`: ported as the `FIELD_THREAD` documentation clarification in
  `lxmf-core/src/constants.rs`.
- `55620bf`: Python `lxmd.py` config-path typo fix; not applicable to the Rust
  `lxmd` config path implementation.
- `599406e`: ported by Rust commit
  `8b98355f7bad2eab36567b87b8367ba009f0a8b1`, adding compression support
  signalling to delivery announce app-data.
- `2ac2b10`: ported by Rust commit
  `4a6dc6f954b5d58d45fe89860d22cda815980cda`, dropping inbound LXMs from
  blackholed source identities before delivery processing.
- `575fb7d` and `5be161c`: Python `LXMessage.write_to_directory` race fixes.
  Rust propagation-store atomic writes are already ported and tested; there is
  no direct Rust `LXMessage.write_to_directory` persistence API at this point.
- `312e0a8`, `044f3d2`, and `bf924c7`: Python version/dependency metadata and
  comment cleanup; no direct Rust-port action.
- `11b2480`, `c877efa`, and `a29c4a0`: Python package/version metadata only; no
  direct Rust crate version change.
- `2086413`: ported in this pass by identifying propagation sync retry links
  with the router identity after `ERROR_NO_IDENTITY`, then retrying the offer.
  Covered by `peer_sync_no_identity_identifies_with_router_identity_and_retries_offer`
  in `lxmf/tests/router_tests.rs`.
- `fab12ad`: Python build-script upload metadata; no Rust-port action.

The constants port is covered by
`test_message_field_constants_match_upstream` and
`test_interaction_field_dict_indices_match_upstream` in
`lxmf-core/tests/interop.rs`.

The post-`b53a3ce` behavior ports are covered by
`delivery_announce_data_signals_compression_support` in `lxmf/src/router.rs`,
`blackholed_source_is_dropped_before_delivery_callback`, and
`peer_sync_no_identity_identifies_with_router_identity_and_retries_offer` in
`lxmf/tests/router_tests.rs`.

The subsequent upstream range
`fab12ad9bf9f997797034950f289fe41a79dcf5a..795fdaa2b0777c13033787d933d1afc94a2377cb`
has also been reviewed. Applicable state-persistence, propagation-sync,
resource-limit, resource-tracking, cancellation, and logging behavior is ported
on the Rust `dev` branch. Python release and dependency metadata, and behavior
already guaranteed by Rust ownership, were explicitly closed as no-op parity
items. The commit-by-commit disposition and test coverage are recorded in
`docs/upstream-lxmf-backlog.md`.

The upstream range
`795fdaa2b0777c13033787d933d1afc94a2377cb..101fd447815b4f4f699f8bb700e0df613f71efce`
(42 commits, LXMF 1.2.0 and 1.3.0) has been reviewed and ported on `dev`:
fractional stamp costs and the transitional announce formats, propagation
node version metadata, delivery/propagation link costs, announce type
filtering, the configurable PN stamp throttle, the corrected encrypted packet
MDU, and the medium-aware outbound retry, path-request and slow-path handling.
The SQLite storage backend (`c7a902f`) is ported (`1f4c272`, `4ce3259`): the
router keeps its transient IDs, stamp costs and tickets in a `state.db` that
upstream Python reads and writes too, importing the legacy files once.
Per-commit dispositions are in `docs/upstream-lxmf-backlog.md`.

The upstream range
`101fd447815b4f4f699f8bb700e0df613f71efce..7dfc8353541f46e1c5aceab4849136dc28bb7855`
(3 commits, LXMF 1.3.1) has been reviewed and ported: message stamps,
propagation stamps and peering keys made against the non-expanded workblock
are accepted (`fbcb642`, transitional upstream), `register_delivery_identity`
takes the delivery announce stamp target value (`442dda3`), and the
transitional fractional PN cost fallback is marked as such (`7dfc835`).

Interop with this baseline is checked three ways:

- `tests/generate_lxmf13_vectors.py` calls the upstream Python code to produce
  `tests/fixtures/lxmf13_vectors.json` (announce builders and parsers, stamp
  valuation and generation, packet limits), consumed by
  `lxmf-core/tests/lxmf13_interop.rs`.
- `tests/generate_state_db.py` writes a `state.db` and legacy cache files
  with upstream's `LXMFStore`, in `tests/fixtures/state_db`, which
  `lxmf/tests/state_db_interop.rs` reads and imports from Rust. With
  `LXMF_SRC` and `RNS_SRC` set, that test also has upstream Python read a
  `state.db` written by the Rust store.
- `tests/interop/run_live.sh` runs upstream Python LXMF against the Rust
  `interop_peer` example over a real RNS TCP link: announces both ways,
  stamped opportunistic and direct (packet and resource) delivery with
  proofs, propagation through the Rust propagation node, and peer sync in
  both directions between Rust and Python propagation nodes. CI runs it as
  the `Python LXMF Interop` job against the pinned upstream commits.

## RNS Dependency Baseline

`lxmf-rs` depends on published Rust Reticulum crates from crates.io:

- `rns-crypto` `=0.2.2`
- `rns-core` `=0.7.0`
- `rns-net` `=0.12.0`

The corresponding `rns-rs` integration baseline is:

- Repository: `git@github.com:lelloman/rns-rs.git`
- Branch used for integration work: `dev`
- GitHub release tag commit: `32f697056661fbf7cf3f71db907cc313b69a677d`
  (`rns-core-v0.7.0`, `rns-net-v0.12.0`, `rns-crypto-v0.2.2`)

The live interop job pins upstream Python RNS at Reticulum
`c5d205ffea16ef4519150745edf644dd03e48e5f` (RNS 1.6.0), the version upstream
LXMF 1.3 requires (`rns>=1.6.0`).

When updating RNS integration, publish the required `rns-rs` crates, update the
exact versions in `Cargo.toml`, and record the release commit here.

The current upstream Python LXMF `1.3.0` baseline requires `rns>=1.6.0`. The
Rust dependency baseline above uses the corresponding latest published `rns-rs`
crates; treat Python RNS dependency bumps as dependency-parity review input,
not as direct Cargo version edits.

When integrating upstream changes, compare this commit against the new LXMF
upstream commit, update protocol constants, message formats, propagation
behavior, fixtures, and compatibility tests as needed, then update this file to
the new baseline commit.
