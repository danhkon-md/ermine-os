use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR no definido"));
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let arena_dir = manifest_dir.join("../molt-arena");

    let arenas = [
        ("arena_clean.S", "arena_clean.bin"),
        ("arena_hostile_cli.S", "arena_hostile_cli.bin"),
        ("arena_npf_violation.S", "arena_npf_violation.bin"),
        ("arena_infinite_spin.S", "arena_infinite_spin.bin"),
        ("arena_hostile_clgi.S", "arena_hostile_clgi.bin"),
        ("arena_hostile_io.S", "arena_hostile_io.bin"),
        ("arena_hostile_msr.S", "arena_hostile_msr.bin"),
        ("arena_hostile_invd.S", "arena_hostile_invd.bin"),
        ("arena_symbiotic_clean.S", "arena_symbiotic_clean.bin"),
    ];

    for (src_name, bin_name) in arenas {
        let src = arena_dir.join(src_name);
        let dst = out_dir.join(bin_name);
        println!("cargo:rerun-if-changed={}", src.display());

        let status = Command::new("nasm")
            .args(["-f", "bin"])
            .arg(&src)
            .arg("-o")
            .arg(&dst)
            .status()
            .expect("No se pudo invocar nasm para ensamblar las arenas");

        assert!(
            status.success(),
            "nasm falló al ensamblar {}",
            src.display()
        );
    }
}
