//! AgentBox runtime: namespaces, cgroups v2, seccomp, capabilities.
//! Week 1 starts here.

/// Runtime version, used by the server and CLI.
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert!(!super::version().is_empty());
    }
}
