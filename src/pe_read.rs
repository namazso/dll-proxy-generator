use crate::arch::{
    Arch, PeClass, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64,
};

const DOS_MAGIC: u16 = 0x5A4D;
const PE_SIGNATURE: u32 = 0x0000_4550;
const PE32_MAGIC: u16 = 0x010B;
const PE32PLUS_MAGIC: u16 = 0x020B;

const DIR_EXPORT: usize = 0;
const DIR_LOAD_CONFIG: usize = 10;

const LOAD_CONFIG64_DVRT_VA_OFFSET: usize = 0xC0;
const LOAD_CONFIG64_DVRT_OFFSET_OFFSET: usize = 0xE0;
const LOAD_CONFIG64_DVRT_SECTION_OFFSET: usize = 0xE4;

const DVRT_SYMBOL_ARM64X: u64 = 6;
const DVRT_FIXUP_ZEROFILL: u16 = 0;
const DVRT_FIXUP_VALUE: u16 = 1;
const DVRT_FIXUP_DELTA: u16 = 2;

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("file is too small or truncated at offset 0x{0:x}")]
    Truncated(usize),
    #[error("invalid DOS header magic")]
    InvalidDosMagic,
    #[error("invalid PE signature")]
    InvalidPeSignature,
    #[error("unsupported optional header magic 0x{0:04x}")]
    UnsupportedOptionalMagic(u16),
    #[error("RVA 0x{0:x} is not mapped by any section")]
    UnmappedRva(u32),
    #[error("input DLL has no export directory")]
    NoExports,
    #[error("invalid export table: {0}")]
    InvalidExports(&'static str),
    #[error("unterminated string at file offset 0x{0:x}")]
    UnterminatedString(usize),
    #[error("non-UTF-8 string at file offset 0x{0:x}")]
    InvalidUtf8(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportTable {
    pub dll_name: Option<String>,
    pub ordinal_base: u32,
    /// One slot per EAT entry (`ordinal = ordinal_base + index`).
    /// `None` represents a hole (zero RVA) in the EAT.
    pub slots: Vec<Option<ExportSlot>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportSlot {
    /// Names attached to this ordinal slot (usually 0 for ordinal-only or 1,
    /// occasionally >1 for aliased exports).
    pub names: Vec<String>,
}

/// Export views extracted from an input PE.
///
/// For a normal PE, only `default` is populated. For an ARM64X or X64X hybrid PE,
/// `alternate` holds the view obtained after applying the `IMAGE_DYNAMIC_RELOCATION_ARM64X`
/// DVRT fixups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedExports {
    pub default_arch: Arch,
    pub default: ExportTable,
    pub alternate: Option<(Arch, ExportTable)>,
}

impl ParsedExports {
    /// Returns the export table matching `arch` if the input carries one,
    /// otherwise falls back to the default view.
    pub fn for_arch(&self, arch: Arch) -> &ExportTable {
        if let Some((alt_arch, alt_exports)) = &self.alternate {
            if alt_arch.machine() == arch.machine() {
                return alt_exports;
            }
        }
        &self.default
    }
}

#[derive(Debug, Clone, Copy)]
struct Section {
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_offset: u32,
}

struct PeView<'a> {
    data: &'a [u8],
    pe_offset: usize,
    machine: u16,
    class: PeClass,
    image_base: u64,
    size_of_headers: u32,
    data_dir_offset: usize,
    num_data_dirs: usize,
    sections: Vec<Section>,
}

impl<'a> PeView<'a> {
    fn parse(data: &'a [u8]) -> Result<Self, ParseError> {
        if read_u16(data, 0)? != DOS_MAGIC {
            return Err(ParseError::InvalidDosMagic);
        }
        let pe_offset = read_u32(data, 0x3C)? as usize;
        if read_u32(data, pe_offset)? != PE_SIGNATURE {
            return Err(ParseError::InvalidPeSignature);
        }

        let coff = pe_offset + 4;
        let machine = read_u16(data, coff)?;
        let num_sections = read_u16(data, coff + 2)? as usize;
        let opt_size = read_u16(data, coff + 16)? as usize;

        let opt = coff + 20;
        let magic = read_u16(data, opt)?;
        let (class, image_base, size_of_headers, num_dirs_off, data_dir_offset) = match magic {
            PE32_MAGIC => (
                PeClass::Pe32,
                read_u32(data, opt + 28)? as u64,
                read_u32(data, opt + 60)?,
                opt + 92,
                opt + 96,
            ),
            PE32PLUS_MAGIC => (
                PeClass::Pe32Plus,
                read_u64(data, opt + 24)?,
                read_u32(data, opt + 60)?,
                opt + 108,
                opt + 112,
            ),
            other => return Err(ParseError::UnsupportedOptionalMagic(other)),
        };

        let num_data_dirs = read_u32(data, num_dirs_off)? as usize;
        let sec_table = opt + opt_size;
        let mut sections = Vec::with_capacity(num_sections);
        for i in 0..num_sections {
            let off = sec_table + i * 40;
            sections.push(Section {
                virtual_size: read_u32(data, off + 8)?,
                virtual_address: read_u32(data, off + 12)?,
                raw_size: read_u32(data, off + 16)?,
                raw_offset: read_u32(data, off + 20)?,
            });
        }

        Ok(Self {
            data,
            pe_offset,
            machine,
            class,
            image_base,
            size_of_headers,
            data_dir_offset,
            num_data_dirs,
            sections,
        })
    }

    fn data_dir(&self, index: usize) -> Result<(u32, u32), ParseError> {
        if index >= self.num_data_dirs {
            return Ok((0, 0));
        }
        let off = self.data_dir_offset + index * 8;
        Ok((read_u32(self.data, off)?, read_u32(self.data, off + 4)?))
    }

    fn rva_to_offset(&self, rva: u32) -> Result<usize, ParseError> {
        if rva < self.size_of_headers {
            return Ok(rva as usize);
        }
        for s in &self.sections {
            let span = s.virtual_size.max(s.raw_size);
            if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span) {
                let delta = rva - s.virtual_address;
                if delta >= s.raw_size {
                    return Err(ParseError::UnmappedRva(rva));
                }
                return Ok((s.raw_offset + delta) as usize);
            }
        }
        Err(ParseError::UnmappedRva(rva))
    }

    fn read_cstr_at_rva(&self, rva: u32) -> Result<String, ParseError> {
        let start = self.rva_to_offset(rva)?;
        let tail = self
            .data
            .get(start..)
            .ok_or(ParseError::Truncated(start))?;
        let len = tail
            .iter()
            .position(|&b| b == 0)
            .ok_or(ParseError::UnterminatedString(start))?;
        let s = std::str::from_utf8(&tail[..len]).map_err(|_| ParseError::InvalidUtf8(start))?;
        Ok(s.to_string())
    }

    fn parse_exports_at(&self, dir_rva: u32) -> Result<ExportTable, ParseError> {
        if dir_rva == 0 {
            return Err(ParseError::NoExports);
        }
        let off = self.rva_to_offset(dir_rva)?;
        let name_rva = read_u32(self.data, off + 12)?;
        let ordinal_base = read_u32(self.data, off + 16)?;
        let num_functions = read_u32(self.data, off + 20)? as usize;
        let num_names = read_u32(self.data, off + 24)? as usize;
        let eat_rva = read_u32(self.data, off + 28)?;
        let npt_rva = read_u32(self.data, off + 32)?;
        let ord_rva = read_u32(self.data, off + 36)?;

        let dll_name = if name_rva != 0 {
            Some(self.read_cstr_at_rva(name_rva)?)
        } else {
            None
        };

        let mut slots = Vec::with_capacity(num_functions);
        if num_functions > 0 {
            let eat_off = self.rva_to_offset(eat_rva)?;
            for i in 0..num_functions {
                let entry = read_u32(self.data, eat_off + i * 4)?;
                if entry == 0 {
                    slots.push(None);
                } else {
                    slots.push(Some(ExportSlot { names: Vec::new() }));
                }
            }
        }

        if num_names > 0 {
            let npt_off = self.rva_to_offset(npt_rva)?;
            let ord_off = self.rva_to_offset(ord_rva)?;
            for i in 0..num_names {
                let sym_rva = read_u32(self.data, npt_off + i * 4)?;
                let ord_idx = read_u16(self.data, ord_off + i * 2)? as usize;
                let sym_name = self.read_cstr_at_rva(sym_rva)?;
                let slot = slots
                    .get_mut(ord_idx)
                    .ok_or(ParseError::InvalidExports("ordinal index exceeds EAT length"))?;
                if let Some(s) = slot {
                    s.names.push(sym_name);
                } else {
                    // Unusual PE where a name points to a zero EAT slot; keep it materialized.
                    *slot = Some(ExportSlot {
                        names: vec![sym_name],
                    });
                }
            }
        }

        Ok(ExportTable {
            dll_name,
            ordinal_base,
            slots,
        })
    }

    /// Locates the `IMAGE_DYNAMIC_RELOCATION_ARM64X` payload in the DVRT, if present,
    /// and applies header-page (page 0) fixups to determine the alternate machine and
    /// export directory RVA.
    fn parse_hybrid_alt_exports(&self) -> Result<Option<(Arch, ExportTable)>, ParseError> {
        if self.class != PeClass::Pe32Plus {
            return Ok(None);
        }
        let alt_machine_expected = match self.machine {
            IMAGE_FILE_MACHINE_ARM64 => IMAGE_FILE_MACHINE_AMD64,
            IMAGE_FILE_MACHINE_AMD64 => IMAGE_FILE_MACHINE_ARM64,
            _ => return Ok(None),
        };

        let (lc_rva, lc_dir_size) = self.data_dir(DIR_LOAD_CONFIG)?;
        if lc_rva == 0 || lc_dir_size < 4 {
            return Ok(None);
        }
        let lc_off = self.rva_to_offset(lc_rva)?;
        let lc_size = (read_u32(self.data, lc_off)? as usize).min(lc_dir_size as usize);

        let dvrt_rva = if lc_size >= LOAD_CONFIG64_DVRT_SECTION_OFFSET + 2 {
            let sec_idx = read_u16(self.data, lc_off + LOAD_CONFIG64_DVRT_SECTION_OFFSET)? as usize;
            let sec_off = read_u32(self.data, lc_off + LOAD_CONFIG64_DVRT_OFFSET_OFFSET)?;
            if sec_idx > 0 && sec_idx <= self.sections.len() {
                self.sections[sec_idx - 1].virtual_address.checked_add(sec_off)
            } else {
                None
            }
        } else {
            None
        }
        .or_else(|| {
            if lc_size >= LOAD_CONFIG64_DVRT_VA_OFFSET + 8 {
                let va = read_u64(self.data, lc_off + LOAD_CONFIG64_DVRT_VA_OFFSET).ok()?;
                if va > self.image_base {
                    u32::try_from(va - self.image_base).ok()
                } else {
                    None
                }
            } else {
                None
            }
        });

        let Some(dvrt_rva) = dvrt_rva else {
            return Ok(None);
        };
        let dvrt_off = match self.rva_to_offset(dvrt_rva) {
            Ok(o) => o,
            Err(_) => return Ok(None),
        };

        let version = read_u32(self.data, dvrt_off)?;
        if version != 1 {
            return Ok(None);
        }
        let table_size = read_u32(self.data, dvrt_off + 4)? as usize;
        let table_end = dvrt_off
            .checked_add(8)
            .and_then(|o| o.checked_add(table_size))
            .ok_or(ParseError::Truncated(dvrt_off))?;
        if table_end > self.data.len() {
            return Ok(None);
        }

        let mut cur = dvrt_off + 8;
        let mut arm64x_block = None;
        while cur + 12 <= table_end {
            let symbol = read_u64(self.data, cur)?;
            let block_size = read_u32(self.data, cur + 8)? as usize;
            let payload_start = cur + 12;
            let Some(payload_end) = payload_start.checked_add(block_size) else {
                break;
            };
            if payload_end > table_end {
                break;
            }
            if symbol == DVRT_SYMBOL_ARM64X {
                arm64x_block = Some(&self.data[payload_start..payload_end]);
                break;
            }
            cur = payload_end;
        }

        let Some(arm64x_bytes) = arm64x_block else {
            return Ok(None);
        };

        // Patch a copy of page 0 (the PE headers) using the page-0 DVRT block.
        let hdr_len = (self.size_of_headers as usize).min(0x1000).min(self.data.len());
        let mut page0 = self.data[..hdr_len].to_vec();
        apply_arm64x_page_fixups(arm64x_bytes, 0, &mut page0)?;

        let patched_machine = read_u16(&page0, self.pe_offset + 4)?;
        let alt_arch = if patched_machine == alt_machine_expected {
            Arch::from_machine(patched_machine)
        } else {
            Arch::from_machine(alt_machine_expected)
        };

        let alt_exp_rva = if DIR_EXPORT < self.num_data_dirs {
            read_u32(&page0, self.data_dir_offset + DIR_EXPORT * 8)?
        } else {
            0
        };
        if alt_exp_rva == 0 {
            return Ok(None);
        }

        let alt_exports = self.parse_exports_at(alt_exp_rva)?;
        Ok(Some((alt_arch, alt_exports)))
    }
}

/// Parses exports from a PE32 or PE32+ DLL, including the alternate view if the
/// input is an ARM64X/X64X hybrid binary.
pub fn parse_exports(data: &[u8]) -> Result<ParsedExports, ParseError> {
    let view = PeView::parse(data)?;
    let (exp_rva, _) = view.data_dir(DIR_EXPORT)?;
    let default = view.parse_exports_at(exp_rva)?;
    let alternate = view.parse_hybrid_alt_exports()?;
    Ok(ParsedExports {
        default_arch: Arch::from_machine(view.machine),
        default,
        alternate,
    })
}

fn apply_arm64x_page_fixups(
    arm64x_bytes: &[u8],
    target_page_rva: u32,
    page: &mut [u8],
) -> Result<(), ParseError> {
    let mut cur = 0usize;
    while cur + 8 <= arm64x_bytes.len() {
        let page_rva = read_u32(arm64x_bytes, cur)?;
        let block_size = read_u32(arm64x_bytes, cur + 4)? as usize;
        if block_size < 8 || cur + block_size > arm64x_bytes.len() {
            break;
        }
        if page_rva == target_page_rva {
            let mut p = cur + 8;
            let end = cur + block_size;
            while p + 2 <= end {
                let rec = read_u16(arm64x_bytes, p)?;
                p += 2;
                if rec == 0 {
                    break;
                }
                let offset = (rec & 0x0FFF) as usize;
                let fixup_type = (rec >> 12) & 0x3;
                let meta = (rec >> 14) & 0x3;

                match fixup_type {
                    DVRT_FIXUP_ZEROFILL => {
                        let size = 1usize << meta;
                        if offset + size <= page.len() {
                            page[offset..offset + size].fill(0);
                        }
                    }
                    DVRT_FIXUP_VALUE => {
                        let size = 1usize << meta;
                        if p + size > end {
                            break;
                        }
                        if offset + size <= page.len() {
                            page[offset..offset + size]
                                .copy_from_slice(&arm64x_bytes[p..p + size]);
                        }
                        p += size;
                    }
                    DVRT_FIXUP_DELTA => {
                        if p + 2 > end {
                            break;
                        }
                        let raw_delta = read_u16(arm64x_bytes, p)? as i32;
                        p += 2;
                        let count = if raw_delta == 0 { 0x10000 } else { raw_delta };
                        let scale = if (meta & 2) != 0 { 8 } else { 4 };
                        let signed_delta = if (meta & 1) != 0 {
                            -(count * scale)
                        } else {
                            count * scale
                        };
                        if offset + 4 <= page.len() {
                            let orig = u32::from_le_bytes(
                                page[offset..offset + 4].try_into().unwrap(),
                            );
                            let updated = orig.wrapping_add_signed(signed_delta);
                            page[offset..offset + 4].copy_from_slice(&updated.to_le_bytes());
                        }
                    }
                    _ => break,
                }
            }
        }
        cur += block_size;
    }
    Ok(())
}

fn read_u16(buf: &[u8], off: usize) -> Result<u16, ParseError> {
    let bytes: [u8; 2] = buf
        .get(off..off + 2)
        .ok_or(ParseError::Truncated(off))?
        .try_into()
        .unwrap();
    Ok(u16::from_le_bytes(bytes))
}

fn read_u32(buf: &[u8], off: usize) -> Result<u32, ParseError> {
    let bytes: [u8; 4] = buf
        .get(off..off + 4)
        .ok_or(ParseError::Truncated(off))?
        .try_into()
        .unwrap();
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64(buf: &[u8], off: usize) -> Result<u64, ParseError> {
    let bytes: [u8; 8] = buf
        .get(off..off + 8)
        .ok_or(ParseError::Truncated(off))?
        .try_into()
        .unwrap();
    Ok(u64::from_le_bytes(bytes))
}
