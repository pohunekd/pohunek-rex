//! The reusable half of `pohunek-rex`: the tolerant session model and the
//! `spawned_by` tree.
//!
//! The spike bridge `pohunek-rex-host` links these modules as a path
//! dependency, so the tree logic is not written twice.

pub mod model;
pub mod tree;
