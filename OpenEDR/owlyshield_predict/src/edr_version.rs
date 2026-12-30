//! The OpenEDR product version reported by this agent.
//!
//! Releases are tagged `viruskov-openedr-<N>` in the repository. The current
//! `development-version` branch is building toward release 40, after the latest
//! release tag `viruskov-openedr-39`, so builds from it report `40-dev`.
//! Switch this to `40-release` when the `viruskov-openedr-40` release is tagged.

pub const EDR_VERSION: &str = "40-dev";
