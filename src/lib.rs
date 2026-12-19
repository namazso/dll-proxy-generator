pub mod arch;
pub mod pe_read;
pub mod pe_write;

use std::fs;
use std::path::{Path, PathBuf};

use arch::{Arch, ExtraImport, ImportSymbol, Target};
use pe_read::{parse_exports, ExportTable, ParseError, ParsedExports};
use pe_write::{build_proxy_dll, BuildError, ProxySpec, ProxyViewSpec};

#[derive(Debug, thiserror::Error)]
pub enum GeneratorError {
    #[error("failed to read '{path}': {source}")]
    ReadFile {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("failed to parse PE '{path}': {source}")]
    ParsePe { path: PathBuf, source: ParseError },
    #[error("failed to build proxy DLL: {0}")]
    Build(#[from] BuildError),
    #[error("input path '{0}' has no file name")]
    MissingFileName(PathBuf),
    #[error("non-UTF-8 file name in '{0}'")]
    NonUtf8FileName(PathBuf),
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
}

/// Optional per-architecture overrides applied to one side of a hybrid build
/// (or to the matching single-architecture build).
#[derive(Debug, Clone, Default)]
pub struct ArchOverride {
    pub dll: Option<PathBuf>,
    pub proxy_target: Option<String>,
    pub import_dll: Option<String>,
    pub import: Option<ImportSymbol>,
}

impl ArchOverride {
    pub fn is_empty(&self) -> bool {
        self.dll.is_none()
            && self.proxy_target.is_none()
            && self.import_dll.is_none()
            && self.import.is_none()
    }
}

/// High-level request independent of CLI argument parsing, for programmatic use and testing.
#[derive(Debug, Clone)]
pub struct GenerateRequest {
    pub target: Target,
    pub dll: PathBuf,
    pub proxy_target: Option<String>,
    pub import_dll: Option<String>,
    pub import: Option<ImportSymbol>,
    pub x64_override: ArchOverride,
    pub arm64_override: ArchOverride,
}

pub fn default_proxy_target(dll_path: &Path) -> Result<String, GeneratorError> {
    let file_name = dll_path
        .file_name()
        .ok_or_else(|| GeneratorError::MissingFileName(dll_path.to_path_buf()))?
        .to_str()
        .ok_or_else(|| GeneratorError::NonUtf8FileName(dll_path.to_path_buf()))?;
    Ok(format!("\\\\.\\GLOBALROOT\\SystemRoot\\System32\\{file_name}"))
}

pub fn generate_proxy(req: &GenerateRequest) -> Result<Vec<u8>, GeneratorError> {
    validate_overrides(req)?;

    let primary_parsed = read_and_parse(&req.dll)?;
    let base_target = match &req.proxy_target {
        Some(t) => t.clone(),
        None => default_proxy_target(&req.dll)?,
    };

    let resolve_view = |arch: Arch| -> Result<ProxyViewSpec, GeneratorError> {
        let ov = match arch {
            Arch::X64 => &req.x64_override,
            Arch::Arm64 => &req.arm64_override,
            _ => &ArchOverride::default(),
        };

        let exports: ExportTable = if let Some(ov_dll) = &ov.dll {
            read_and_parse(ov_dll)?.for_arch(arch).clone()
        } else {
            primary_parsed.for_arch(arch).clone()
        };

        let proxy_target = if let Some(t) = &ov.proxy_target {
            t.clone()
        } else if let Some(ov_dll) = &ov.dll {
            if req.proxy_target.is_some() {
                base_target.clone()
            } else {
                default_proxy_target(ov_dll)?
            }
        } else {
            base_target.clone()
        };

        let import_dll = ov.import_dll.as_ref().or(req.import_dll.as_ref());
        let import_sym = ov.import.as_ref().or(req.import.as_ref());
        let imports = match (import_dll, import_sym) {
            (Some(dll), Some(sym)) => vec![ExtraImport {
                dll: dll.clone(),
                symbol: sym.clone(),
            }],
            (None, None) => Vec::new(),
            (Some(_), None) => {
                return Err(GeneratorError::InvalidConfig(format!(
                    "import DLL specified for {arch} without an import symbol"
                )));
            }
            (None, Some(_)) => {
                return Err(GeneratorError::InvalidConfig(format!(
                    "import symbol specified for {arch} without an import DLL"
                )));
            }
        };

        Ok(ProxyViewSpec {
            exports,
            proxy_target,
            imports,
        })
    };

    let default_view = resolve_view(req.target.default_arch())?;
    let alternate_view = match req.target.alternate_arch() {
        Some(alt_arch) => Some(resolve_view(alt_arch)?),
        None => None,
    };

    let bytes = build_proxy_dll(&ProxySpec {
        target: req.target,
        default_view,
        alternate_view,
    })?;
    Ok(bytes)
}

fn validate_overrides(req: &GenerateRequest) -> Result<(), GeneratorError> {
    if !req.target.is_hybrid() {
        let arch = req.target.default_arch();
        if !req.x64_override.is_empty() && arch != Arch::X64 {
            return Err(GeneratorError::InvalidConfig(format!(
                "--x64-* overrides are not valid for target '{}'",
                req.target
            )));
        }
        if !req.arm64_override.is_empty() && arch != Arch::Arm64 {
            return Err(GeneratorError::InvalidConfig(format!(
                "--arm64-* overrides are not valid for target '{}'",
                req.target
            )));
        }
    }
    Ok(())
}

fn read_and_parse(path: &Path) -> Result<ParsedExports, GeneratorError> {
    let data = fs::read(path).map_err(|source| GeneratorError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?;
    parse_exports(&data).map_err(|source| GeneratorError::ParsePe {
        path: path.to_path_buf(),
        source,
    })
}
