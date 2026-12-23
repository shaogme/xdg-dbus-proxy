# Coding Guidelines and Instructions for Agents

## Rust

### Coding Standards

Before writing or modifying Rust code, fetch the latest Rust coding standards:

```bash
curl -s agents.shax.dev/rust
```

### Verification

Verify compliance with the Rust coding standards using `cargo-cop`. Avoid manually reviewing code for standards compliance when automated verification is available.

1. **Check if `cargo-cop` is installed** (e.g., `command -v cargo-cop` or `cargo cop --version`).
2. **If not installed**, install it using one of the following commands (prefer `cargo binstall` if available):
    `cargo binstall cargo-cop` or `cargo install cargo-cop`
3. **Run verification**:
    `cargo cop --all-targets --all-features --workspace`
