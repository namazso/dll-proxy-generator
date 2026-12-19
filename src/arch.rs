use std::fmt;
use std::str::FromStr;

pub const IMAGE_FILE_MACHINE_I386: u16 = 0x014C;
pub const IMAGE_FILE_MACHINE_ARMNT: u16 = 0x01C4;
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
pub const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeClass {
    Pe32,
    Pe32Plus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X86,
    X64,
    Arm64,
    Arm,
    Raw { machine: u16, class: PeClass },
}

impl Arch {
    pub fn machine(self) -> u16 {
        match self {
            Arch::X86 => IMAGE_FILE_MACHINE_I386,
            Arch::X64 => IMAGE_FILE_MACHINE_AMD64,
            Arch::Arm64 => IMAGE_FILE_MACHINE_ARM64,
            Arch::Arm => IMAGE_FILE_MACHINE_ARMNT,
            Arch::Raw { machine, .. } => machine,
        }
    }

    pub fn pe_class(self) -> PeClass {
        match self {
            Arch::X86 | Arch::Arm => PeClass::Pe32,
            Arch::X64 | Arch::Arm64 => PeClass::Pe32Plus,
            Arch::Raw { class, .. } => class,
        }
    }

    pub fn from_machine(machine: u16) -> Self {
        match machine {
            IMAGE_FILE_MACHINE_I386 => Arch::X86,
            IMAGE_FILE_MACHINE_AMD64 => Arch::X64,
            IMAGE_FILE_MACHINE_ARM64 => Arch::Arm64,
            IMAGE_FILE_MACHINE_ARMNT => Arch::Arm,
            other => Arch::Raw {
                machine: other,
                class: PeClass::Pe32Plus,
            },
        }
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Arch::X86 => write!(f, "x86"),
            Arch::X64 => write!(f, "x64"),
            Arch::Arm64 => write!(f, "arm64"),
            Arch::Arm => write!(f, "arm"),
            Arch::Raw { machine, .. } => write!(f, "0x{machine:04X}"),
        }
    }
}

/// Output PE target.
///
/// Single-architecture targets produce a standard PE32 or PE32+ DLL.
/// Hybrid targets produce a PE32+ DLL with an `IMAGE_DYNAMIC_RELOCATION_ARM64X` DVRT
/// block that swaps the COFF machine and Export/Import/IAT directories when loaded
/// under the alternate architecture on Windows on ARM:
/// - `Arm64X`: ARM64 default headers, patched to AMD64 for x64 and ARM64EC processes.
/// - `X64X`: AMD64 default headers, patched to ARM64 for native ARM64 processes
///   (and ignored by x64 Windows, so one DLL loads on native x64, ARM64-emulated x64/ARM64EC,
///   and native ARM64).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Single(Arch),
    Arm64X,
    X64X,
}

impl Target {
    pub fn is_hybrid(self) -> bool {
        matches!(self, Target::Arm64X | Target::X64X)
    }

    pub fn default_arch(self) -> Arch {
        match self {
            Target::Single(a) => a,
            Target::Arm64X => Arch::Arm64,
            Target::X64X => Arch::X64,
        }
    }

    pub fn alternate_arch(self) -> Option<Arch> {
        match self {
            Target::Single(_) => None,
            Target::Arm64X => Some(Arch::X64),
            Target::X64X => Some(Arch::Arm64),
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Single(a) => write!(f, "{a}"),
            Target::Arm64X => write!(f, "arm64x"),
            Target::X64X => write!(f, "x64x"),
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("invalid machine/target '{0}': expected x64, x86, arm64, arm64ec, arm64x, x64x, arm, or a numeric COFF machine ID")]
pub struct ParseTargetError(pub String);

impl FromStr for Target {
    type Err = ParseTargetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let lower = s.trim().to_ascii_lowercase();
        match lower.as_str() {
            // Linked ARM64EC binaries carry IMAGE_FILE_MACHINE_AMD64; x64 and ARM64EC
            // share one process machine value and loader view.
            "x64" | "amd64" | "x86_64" | "arm64ec" => Ok(Target::Single(Arch::X64)),
            "x86" | "i386" | "win32" => Ok(Target::Single(Arch::X86)),
            "arm64" | "aarch64" => Ok(Target::Single(Arch::Arm64)),
            "arm" | "arm32" | "armnt" => Ok(Target::Single(Arch::Arm)),
            "arm64x" => Ok(Target::Arm64X),
            "x64x" | "hybrid" | "universal64" => Ok(Target::X64X),
            _ => {
                let parsed = if let Some(hex) = lower.strip_prefix("0x") {
                    u16::from_str_radix(hex, 16)
                } else {
                    lower.parse::<u16>()
                };
                match parsed {
                    Ok(m) => Ok(Target::Single(Arch::from_machine(m))),
                    Err(_) => Err(ParseTargetError(s.to_string())),
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportSymbol {
    Name(String),
    Ordinal(u16),
}

impl FromStr for ImportSymbol {
    type Err = std::num::ParseIntError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some(rest) = s.strip_prefix('#') {
            Ok(ImportSymbol::Ordinal(rest.parse::<u16>()?))
        } else {
            Ok(ImportSymbol::Name(s.to_string()))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtraImport {
    pub dll: String,
    pub symbol: ImportSymbol,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_named_and_numeric_targets() {
        assert_eq!("x64".parse::<Target>().unwrap(), Target::Single(Arch::X64));
        assert_eq!("AMD64".parse::<Target>().unwrap(), Target::Single(Arch::X64));
        assert_eq!("arm64ec".parse::<Target>().unwrap(), Target::Single(Arch::X64));
        assert_eq!("x86".parse::<Target>().unwrap(), Target::Single(Arch::X86));
        assert_eq!("i386".parse::<Target>().unwrap(), Target::Single(Arch::X86));
        assert_eq!("ARM64".parse::<Target>().unwrap(), Target::Single(Arch::Arm64));
        assert_eq!("arm64x".parse::<Target>().unwrap(), Target::Arm64X);
        assert_eq!("x64x".parse::<Target>().unwrap(), Target::X64X);
        assert_eq!("34404".parse::<Target>().unwrap(), Target::Single(Arch::X64));
        assert_eq!("0x8664".parse::<Target>().unwrap(), Target::Single(Arch::X64));
        assert_eq!("43620".parse::<Target>().unwrap(), Target::Single(Arch::Arm64));
        assert_eq!("332".parse::<Target>().unwrap(), Target::Single(Arch::X86));
        assert!("bogus".parse::<Target>().is_err());
    }

    #[test]
    fn parses_import_symbol() {
        assert_eq!(
            "Dummy".parse::<ImportSymbol>().unwrap(),
            ImportSymbol::Name("Dummy".into())
        );
        assert_eq!(
            "#42".parse::<ImportSymbol>().unwrap(),
            ImportSymbol::Ordinal(42)
        );
        assert!("#notanumber".parse::<ImportSymbol>().is_err());
    }
}
