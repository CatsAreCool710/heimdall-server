fn main() {
    // HEIMDALL_VERSION, HEIMDALL_BUILD_INFO and the rest: see heimdall-build.
    heimdall_build::stamp();
    // Rebuild when a migration is added or changed: sqlx::migrate! embeds them.
    println!("cargo:rerun-if-changed=migrations");
}
