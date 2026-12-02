// The web app (`web/dist`) is embedded into the binary at compile time. Without this, Cargo would
// not notice a rebuilt app (or a file added to it) and would ship the old copy.
fn main() {
    println!("cargo:rerun-if-changed=web/dist");
    println!("cargo:rerun-if-changed=build.rs");
}
