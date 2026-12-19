//! The vault's former name, kept as an alias: the same program as `enclave-signerd`.

#[path = "../main.rs"]
mod vault;

fn main() -> anyhow::Result<()> {
    vault::main()
}
