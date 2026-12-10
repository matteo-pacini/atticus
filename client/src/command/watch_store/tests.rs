use super::*;

#[test]
fn test_strip_lock_file() {
    let base = "/nix/store/9r8fn4scfx6h3n4fwfb9ri3apqnyg1wn-foo";
    assert_eq!(
        Some(PathBuf::from(base)),
        strip_lock_file(Path::new(&format!("{base}.lock"))),
    );

    let ignored = [
        "/nix/store/9r8fn4scfx6h3n4fwfb9ri3apqnyg1wn-foo.drv.lock",
        "/nix/store/9r8fn4scfx6h3n4fwfb9ri3apqnyg1wn-source.lock",
        base,
    ];
    for path in ignored {
        assert_eq!(None, strip_lock_file(Path::new(path)), "path {path}");
    }
}
