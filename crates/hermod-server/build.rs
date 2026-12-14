fn main() {
    // HERMOD_VERSION, HERMOD_BUILD_INFO and the rest: see hermod-build.
    hermod_build::stamp();
    // Rebuild when a migration is added or changed: sqlx::migrate! embeds them.
    println!("cargo:rerun-if-changed=migrations");
}
