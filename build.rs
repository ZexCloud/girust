use std::fs;

// The web app (`web/dist`) is embedded into the binary at compile time.
fn main() {
    // The embedder needs the folder to exist. Git does not keep an empty directory, and the app's
    // own build (`npm run build`) empties it, so it is created here rather than tracked: a clean
    // checkout then builds with no app in it, and says so at `/`.
    let _ = fs::create_dir_all("web/dist");
    // Without this Cargo would not notice a rebuilt app (or a file added to it) and would ship the
    // old copy.
    println!("cargo:rerun-if-changed=web/dist");
    println!("cargo:rerun-if-changed=build.rs");
}
