use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use dll_proxy_generator::arch::{Arch, ImportSymbol, Target};
use dll_proxy_generator::pe_read::parse_exports;
use dll_proxy_generator::{generate_proxy, ArchOverride, GenerateRequest};

fn find_vcvarsall() -> Option<PathBuf> {
    let candidates = [
        r"C:\BuildTools\VC\Auxiliary\Build\vcvarsall.bat",
        r"C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvarsall.bat",
        r"C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvarsall.bat",
        r"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat",
        r"C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvarsall.bat",
    ];
    candidates.iter().map(PathBuf::from).find(|p| p.exists())
}

fn run_bat(dir: &Path, script: &str) {
    let bat = dir.join("build_step.bat");
    fs::write(&bat, script).expect("write bat");
    let out = Command::new("cmd")
        .args(["/c", bat.to_str().unwrap()])
        .output()
        .expect("run cmd");
    if !out.status.success() {
        panic!(
            "batch script failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

fn build_fixture(dir: &Path, vcvars: &Path) {
    // Backing target DLL: exports a named symbol, an aliased symbol, an ordinal-only symbol
    // with a hole in the ordinal table, and a symbol starting at ordinal base 5.
    fs::write(
        dir.join("target.c"),
        r#"
#include <windows.h>
int __stdcall NamedExport(void) { return TARGET_VAL; }
int __stdcall OrdinalExport(void) { return TARGET_VAL + 1000; }
int __stdcall AliasTarget(void) { return TARGET_VAL + 2000; }
"#,
    )
    .unwrap();

    fs::write(
        dir.join("target.def"),
        r#"
EXPORTS
    NamedExport   @5
    OrdinalExport @8 NONAME
    AliasA = AliasTarget @10
    AliasB = AliasTarget @11
"#,
    )
    .unwrap();

    // Extra sideloaded DLL: prints a marker on DLL_PROCESS_ATTACH and exports both a named
    // dummy symbol and an ordinal-only dummy symbol.
    fs::write(
        dir.join("extra.c"),
        r#"
#include <windows.h>
#include <stdio.h>
void __stdcall DummyExport(void) {}
void __stdcall DummyOrdinal(void) {}
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) {
    (void)h; (void)r;
    if (reason == DLL_PROCESS_ATTACH) {
        printf("EXTRA:%s\n", EXTRA_TAG);
        fflush(stdout);
    }
    return TRUE;
}
"#,
    )
    .unwrap();

    fs::write(
        dir.join("extra.def"),
        r#"
EXPORTS
    DummyExport  @1
    DummyOrdinal @7 NONAME
"#,
    )
    .unwrap();

    // Generic loader that exercises LoadLibraryA + GetProcAddress by name and by ordinal.
    fs::write(
        dir.join("loader.c"),
        r#"
#include <windows.h>
#include <stdio.h>
typedef int (__stdcall *fn_t)(void);
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    HMODULE h = LoadLibraryA(argv[1]);
    if (!h) {
        printf("LOAD_FAIL:%lu\n", GetLastError());
        return 1;
    }
    fn_t f_named = (fn_t)GetProcAddress(h, "NamedExport");
    fn_t f_ord   = (fn_t)GetProcAddress(h, MAKEINTRESOURCEA(8));
    fn_t f_a     = (fn_t)GetProcAddress(h, "AliasA");
    fn_t f_b     = (fn_t)GetProcAddress(h, "AliasB");
    if (!f_named || !f_ord || !f_a || !f_b) {
        printf("GPA_FAIL:%p,%p,%p,%p\n", (void*)f_named, (void*)f_ord, (void*)f_a, (void*)f_b);
        return 1;
    }
    printf("RESULTS:%d,%d,%d,%d\n", f_named(), f_ord(), f_a(), f_b());
    return 0;
}
"#,
    )
    .unwrap();

    let vcvars_s = vcvars.display();
    let dir_s = dir.display();
    let script = format!(
        r#"@echo off
cd /d "{dir_s}"
call "{vcvars_s}" x64 >nul
cl /nologo /O1 loader.c /Fe:loader_x64.exe || exit /b 1
cl /nologo /LD /O1 /DTARGET_VAL=64 target.c target.def /Fe:target_x64.dll || exit /b 1
cl /nologo /LD /O1 /DEXTRA_TAG=\"x64\" extra.c extra.def /Fe:extra_x64.dll || exit /b 1

call "{vcvars_s}" x86 >nul
cl /nologo /O1 loader.c /Fe:loader_x86.exe || exit /b 1
cl /nologo /LD /O1 /DTARGET_VAL=86 target.c target.def /Fe:target_x86.dll || exit /b 1
cl /nologo /LD /O1 /DEXTRA_TAG=\"x86\" extra.c extra.def /Fe:extra_x86.dll || exit /b 1
"#
    );
    run_bat(dir, &script);
}

#[test]
fn end_to_end_x64_x86_and_x64x_proxies_load_on_windows() {
    let Some(vcvars) = find_vcvarsall() else {
        eprintln!("skipping end-to-end Windows loader test: vcvarsall.bat not found");
        return;
    };

    let dir = std::env::temp_dir().join(format!(
        "dpg-e2e-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    build_fixture(&dir, &vcvars);

    // 1. x64 single-arch proxy (import by name)
    let x64_proxy = dir.join("proxy_x64.dll");
    let bytes = generate_proxy(&GenerateRequest {
        target: Target::Single(Arch::X64),
        dll: dir.join("target_x64.dll"),
        proxy_target: Some("target_x64".into()),
        import_dll: Some("extra_x64.dll".into()),
        import: Some(ImportSymbol::Name("DummyExport".into())),
        x64_override: ArchOverride::default(),
        arm64_override: ArchOverride::default(),
    })
    .unwrap();
    fs::write(&x64_proxy, &bytes).unwrap();

    let out = Command::new(dir.join("loader_x64.exe"))
        .arg(&x64_proxy)
        .current_dir(&dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "x64 loader failed: {stdout}");
    assert!(stdout.contains("EXTRA:x64"), "missing sideload marker: {stdout}");
    assert!(
        stdout.contains("RESULTS:64,1064,2064,2064"),
        "unexpected x64 results: {stdout}"
    );

    // 2. x86 PE32 single-arch proxy (import by ordinal)
    let x86_proxy = dir.join("proxy_x86.dll");
    let bytes = generate_proxy(&GenerateRequest {
        target: Target::Single(Arch::X86),
        dll: dir.join("target_x86.dll"),
        proxy_target: Some("target_x86".into()),
        import_dll: Some("extra_x86.dll".into()),
        import: Some(ImportSymbol::Ordinal(7)),
        x64_override: ArchOverride::default(),
        arm64_override: ArchOverride::default(),
    })
    .unwrap();
    fs::write(&x86_proxy, &bytes).unwrap();

    let out = Command::new(dir.join("loader_x86.exe"))
        .arg(&x86_proxy)
        .current_dir(&dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "x86 loader failed: {stdout}");
    assert!(stdout.contains("EXTRA:x86"), "missing x86 sideload marker: {stdout}");
    assert!(
        stdout.contains("RESULTS:86,1086,2086,2086"),
        "unexpected x86 results: {stdout}"
    );

    // 3. x64x hybrid proxy (loads cleanly on native x64 Windows using x64 side,
    //    while carrying a valid ARM64 DVRT alternate view)
    let x64x_proxy = dir.join("proxy_x64x.dll");
    let bytes = generate_proxy(&GenerateRequest {
        target: Target::X64X,
        dll: dir.join("target_x64.dll"),
        proxy_target: Some("target_x64".into()),
        import_dll: Some("extra_x64.dll".into()),
        import: Some(ImportSymbol::Name("DummyExport".into())),
        x64_override: ArchOverride::default(),
        arm64_override: ArchOverride {
            dll: None,
            proxy_target: Some("target_arm64".into()),
            import_dll: Some("extra_arm64.dll".into()),
            import: Some(ImportSymbol::Ordinal(7)),
        },
    })
    .unwrap();
    let parsed = parse_exports(&bytes).unwrap();
    assert_eq!(parsed.default_arch, Arch::X64);
    assert_eq!(parsed.alternate.as_ref().unwrap().0, Arch::Arm64);
    fs::write(&x64x_proxy, &bytes).unwrap();

    let out = Command::new(dir.join("loader_x64.exe"))
        .arg(&x64x_proxy)
        .current_dir(&dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "x64x loader failed on x64 host: {stdout}");
    assert!(stdout.contains("EXTRA:x64"), "missing x64x sideload marker: {stdout}");
    assert!(
        stdout.contains("RESULTS:64,1064,2064,2064"),
        "unexpected x64x results: {stdout}"
    );

    let _ = fs::remove_dir_all(&dir);
}
