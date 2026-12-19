use crate::arch::{Arch, ExtraImport, ImportSymbol, PeClass, Target};
use crate::pe_read::ExportTable;

const FILE_ALIGN: usize = 0x200;
const SECTION_ALIGN: usize = 0x1000;
const FIRST_SECTION_RVA: u32 = 0x1000;

const DOS_MAGIC: u16 = 0x5A4D;
const PE_OFFSET: u32 = 0x40;
const PE_SIGNATURE: u32 = 0x0000_4550;

const PE32_MAGIC: u16 = 0x010B;
const PE32PLUS_MAGIC: u16 = 0x020B;
const PE32_OPT_HEADER_SIZE: u16 = 0xE0;
const PE32PLUS_OPT_HEADER_SIZE: u16 = 0xF0;

const IMAGE_FILE_EXECUTABLE_IMAGE: u16 = 0x0002;
const IMAGE_FILE_LARGE_ADDRESS_AWARE: u16 = 0x0020;
const IMAGE_FILE_32BIT_MACHINE: u16 = 0x0100;
const IMAGE_FILE_DLL: u16 = 0x2000;

const IMAGE_SUBSYSTEM_WINDOWS_GUI: u16 = 2;

const IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA: u16 = 0x0020;
const IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE: u16 = 0x0040;
const IMAGE_DLLCHARACTERISTICS_NX_COMPAT: u16 = 0x0100;

const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
const IMAGE_SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;

// 64-bit high-entropy-VA images require an image base >= 4 GiB; Windows rejects
// hybrid conditional fixups when the base is below 0x1_0000_0000.
const IMAGE_BASE_PE32: u32 = 0x1000_0000;
const IMAGE_BASE_PE32PLUS: u64 = 0x0000_0001_8000_0000;

const LOAD_CONFIG64_SIZE: usize = 0x148;
const LOAD_CONFIG64_DVRT_OFFSET_OFF: usize = 0xE0;
const LOAD_CONFIG64_DVRT_SECTION_OFF: usize = 0xE4;

const DVRT_SYMBOL_ARM64X: u64 = 6;
const DVRT_FIXUP_VALUE: u16 = 1;
const DVRT_SIZE_2BYTES: u16 = 1;
const DVRT_SIZE_4BYTES: u16 = 2;

const fn data_dir_rva_offset(index: usize) -> u16 {
    (OFF_PE32PLUS_DATA_DIRS + index * 8) as u16
}

const fn data_dir_size_offset(index: usize) -> u16 {
    (OFF_PE32PLUS_DATA_DIRS + index * 8 + 4) as u16
}

// Fixed offsets in the PE32+ header page (with e_lfanew == 0x40), used by ARM64X DVRT fixups.
const OFF_COFF_MACHINE: u16 = 0x044;
const OFF_PE32PLUS_DATA_DIRS: usize = 0x0C8;
const OFF_DIR_EXPORT_RVA: u16 = data_dir_rva_offset(0);
const OFF_DIR_EXPORT_SIZE: u16 = data_dir_size_offset(0);
const OFF_DIR_IMPORT_RVA: u16 = data_dir_rva_offset(1);
const OFF_DIR_IMPORT_SIZE: u16 = data_dir_size_offset(1);
const OFF_DIR_IAT_RVA: u16 = data_dir_rva_offset(12);
const OFF_DIR_IAT_SIZE: u16 = data_dir_size_offset(12);

#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("string contains interior NUL byte: {0:?}")]
    InteriorNul(String),
    #[error("hybrid target {0} requires an alternate view")]
    MissingAlternateView(Target),
    #[error("single-architecture target {0} does not accept an alternate view")]
    UnexpectedAlternateView(Target),
    #[error("export table has more than 65535 entries")]
    TooManyExports,
    #[error("image section exceeds 4 GiB")]
    ImageTooLarge,
}

#[derive(Debug, Clone)]
pub struct ProxyViewSpec {
    pub exports: ExportTable,
    pub proxy_target: String,
    pub imports: Vec<ExtraImport>,
}

#[derive(Debug, Clone)]
pub struct ProxySpec {
    pub target: Target,
    pub default_view: ProxyViewSpec,
    pub alternate_view: Option<ProxyViewSpec>,
}

#[derive(Debug, Clone, Copy, Default)]
struct DirEntry {
    rva: u32,
    size: u32,
}

struct BuiltImports {
    dir: DirEntry,
    iat: DirEntry,
    bytes: Vec<u8>,
}

struct BuiltExports {
    dir: DirEntry,
    bytes: Vec<u8>,
}

pub fn build_proxy_dll(spec: &ProxySpec) -> Result<Vec<u8>, BuildError> {
    match (spec.target, &spec.alternate_view) {
        (Target::Single(arch), None) => build_single_pe(arch, &spec.default_view),
        (Target::Single(_), Some(_)) => Err(BuildError::UnexpectedAlternateView(spec.target)),
        (Target::Arm64X | Target::X64X, Some(alt)) => {
            build_hybrid_pe(spec.target, &spec.default_view, alt)
        }
        (Target::Arm64X | Target::X64X, None) => Err(BuildError::MissingAlternateView(spec.target)),
    }
}

fn build_single_pe(arch: Arch, view: &ProxyViewSpec) -> Result<Vec<u8>, BuildError> {
    let class = arch.pe_class();
    let mut rdata = Vec::new();

    let imp = if view.imports.is_empty() {
        None
    } else {
        let built = build_import_block(FIRST_SECTION_RVA, class, &view.imports)?;
        rdata.extend_from_slice(&built.bytes);
        Some(built)
    };

    let exp_rva = FIRST_SECTION_RVA
        .checked_add(u32::try_from(rdata.len()).map_err(|_| BuildError::ImageTooLarge)?)
        .ok_or(BuildError::ImageTooLarge)?;
    let exp = build_export_block(exp_rva, &view.exports, &view.proxy_target)?;
    rdata.extend_from_slice(&exp.bytes);

    let rdata_vsize = u32::try_from(rdata.len()).map_err(|_| BuildError::ImageTooLarge)?;
    pad_to(&mut rdata, FILE_ALIGN);
    let rdata_raw_size = u32::try_from(rdata.len()).map_err(|_| BuildError::ImageTooLarge)?;

    let mut dirs = [DirEntry::default(); 16];
    dirs[0] = exp.dir;
    if let Some(imp) = imp {
        dirs[1] = imp.dir;
        dirs[12] = imp.iat;
    }

    let size_of_image = FIRST_SECTION_RVA
        .checked_add(align_up_u32(rdata_vsize.max(1), SECTION_ALIGN)?)
        .ok_or(BuildError::ImageTooLarge)?;

    let sections = [SectionSpec {
        name: *b".rdata\0\0",
        virtual_size: rdata_vsize,
        virtual_address: FIRST_SECTION_RVA,
        raw_size: rdata_raw_size,
        raw_offset: FILE_ALIGN as u32,
        characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
    }];

    let header = build_pe_headers(arch, &dirs, &sections, size_of_image, rdata_raw_size);
    let mut out = Vec::with_capacity(header.len() + rdata.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&rdata);
    Ok(out)
}

fn build_hybrid_pe(
    target: Target,
    default_view: &ProxyViewSpec,
    alt_view: &ProxyViewSpec,
) -> Result<Vec<u8>, BuildError> {
    let default_arch = target.default_arch();
    let alt_arch = target
        .alternate_arch()
        .expect("hybrid target always has an alternate arch");
    debug_assert_eq!(default_arch.pe_class(), PeClass::Pe32Plus);
    debug_assert_eq!(alt_arch.pe_class(), PeClass::Pe32Plus);

    // Section 1 (.rdata): LoadConfig64, default imports/exports, alternate imports/exports.
    let mut rdata = Vec::new();

    let load_config_rva = FIRST_SECTION_RVA;
    rdata.resize(align_up(LOAD_CONFIG64_SIZE, 16), 0);

    let def_imp = if default_view.imports.is_empty() {
        None
    } else {
        let rva = section_rva(FIRST_SECTION_RVA, rdata.len())?;
        let built = build_import_block(rva, PeClass::Pe32Plus, &default_view.imports)?;
        rdata.extend_from_slice(&built.bytes);
        Some(built)
    };

    let alt_imp = if alt_view.imports.is_empty() {
        None
    } else {
        let rva = section_rva(FIRST_SECTION_RVA, rdata.len())?;
        let built = build_import_block(rva, PeClass::Pe32Plus, &alt_view.imports)?;
        rdata.extend_from_slice(&built.bytes);
        Some(built)
    };

    let def_exp_rva = section_rva(FIRST_SECTION_RVA, rdata.len())?;
    let def_exp = build_export_block(def_exp_rva, &default_view.exports, &default_view.proxy_target)?;
    rdata.extend_from_slice(&def_exp.bytes);

    let alt_exp_rva = section_rva(FIRST_SECTION_RVA, rdata.len())?;
    let alt_exp = build_export_block(alt_exp_rva, &alt_view.exports, &alt_view.proxy_target)?;
    rdata.extend_from_slice(&alt_exp.bytes);

    // Section 2 (.reloc): an empty 8-byte base relocation block followed by the ARM64X DVRT.
    // Windows requires a non-empty Base Relocation Directory for MiCreateImageFileMap to set up
    // the relocation info needed to invoke conditional fixups.
    let mut reloc = Vec::new();
    reloc.extend_from_slice(&FIRST_SECTION_RVA.to_le_bytes());
    reloc.extend_from_slice(&8u32.to_le_bytes());
    let base_reloc_size = reloc.len() as u32;

    let dvrt_offset_in_reloc = reloc.len() as u32;
    let alt_imp_dir = alt_imp.as_ref().map(|i| i.dir).unwrap_or_default();
    let alt_iat_dir = alt_imp.as_ref().map(|i| i.iat).unwrap_or_default();
    let dvrt = build_arm64x_dvrt(
        alt_arch.machine(),
        alt_exp.dir,
        alt_imp_dir,
        alt_iat_dir,
    );
    reloc.extend_from_slice(&dvrt);

    // Populate IMAGE_LOAD_CONFIG_DIRECTORY64 in .rdata.
    write_u32(&mut rdata, 0, LOAD_CONFIG64_SIZE as u32);
    write_u32(&mut rdata, LOAD_CONFIG64_DVRT_OFFSET_OFF, dvrt_offset_in_reloc);
    write_u16(&mut rdata, LOAD_CONFIG64_DVRT_SECTION_OFF, 2); // 1-based index of .reloc

    let rdata_vsize = u32::try_from(rdata.len()).map_err(|_| BuildError::ImageTooLarge)?;
    pad_to(&mut rdata, FILE_ALIGN);
    let rdata_raw_size = u32::try_from(rdata.len()).map_err(|_| BuildError::ImageTooLarge)?;

    let reloc_rva = FIRST_SECTION_RVA
        .checked_add(align_up_u32(rdata_vsize.max(1), SECTION_ALIGN)?)
        .ok_or(BuildError::ImageTooLarge)?;
    let reloc_vsize = u32::try_from(reloc.len()).map_err(|_| BuildError::ImageTooLarge)?;
    pad_to(&mut reloc, FILE_ALIGN);
    let reloc_raw_size = u32::try_from(reloc.len()).map_err(|_| BuildError::ImageTooLarge)?;

    let size_of_image = reloc_rva
        .checked_add(align_up_u32(reloc_vsize.max(1), SECTION_ALIGN)?)
        .ok_or(BuildError::ImageTooLarge)?;

    let mut dirs = [DirEntry::default(); 16];
    dirs[0] = def_exp.dir;
    if let Some(imp) = def_imp {
        dirs[1] = imp.dir;
        dirs[12] = imp.iat;
    }
    dirs[5] = DirEntry {
        rva: reloc_rva,
        size: base_reloc_size,
    };
    dirs[10] = DirEntry {
        rva: load_config_rva,
        size: LOAD_CONFIG64_SIZE as u32,
    };

    let sections = [
        SectionSpec {
            name: *b".rdata\0\0",
            virtual_size: rdata_vsize,
            virtual_address: FIRST_SECTION_RVA,
            raw_size: rdata_raw_size,
            raw_offset: FILE_ALIGN as u32,
            characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        },
        SectionSpec {
            name: *b".reloc\0\0",
            virtual_size: reloc_vsize,
            virtual_address: reloc_rva,
            raw_size: reloc_raw_size,
            raw_offset: FILE_ALIGN as u32 + rdata_raw_size,
            characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA
                | IMAGE_SCN_MEM_DISCARDABLE
                | IMAGE_SCN_MEM_READ,
        },
    ];

    let header = build_pe_headers(
        default_arch,
        &dirs,
        &sections,
        size_of_image,
        rdata_raw_size + reloc_raw_size,
    );
    let mut out = Vec::with_capacity(header.len() + rdata.len() + reloc.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&rdata);
    out.extend_from_slice(&reloc);
    Ok(out)
}

fn build_arm64x_dvrt(
    alt_machine: u16,
    alt_exp: DirEntry,
    alt_imp: DirEntry,
    alt_iat: DirEntry,
) -> Vec<u8> {
    let mut entries = Vec::new();
    push_dvrt_value_u16(&mut entries, OFF_COFF_MACHINE, alt_machine);
    push_dvrt_value_u32(&mut entries, OFF_DIR_EXPORT_RVA, alt_exp.rva);
    push_dvrt_value_u32(&mut entries, OFF_DIR_EXPORT_SIZE, alt_exp.size);
    push_dvrt_value_u32(&mut entries, OFF_DIR_IMPORT_RVA, alt_imp.rva);
    push_dvrt_value_u32(&mut entries, OFF_DIR_IMPORT_SIZE, alt_imp.size);
    push_dvrt_value_u32(&mut entries, OFF_DIR_IAT_RVA, alt_iat.rva);
    push_dvrt_value_u32(&mut entries, OFF_DIR_IAT_SIZE, alt_iat.size);

    // MiValidateChpeFixupBlock requires block size to be 4-byte aligned, with an optional
    // trailing 0x0000 word as padding when entries end on a 2-byte boundary.
    if entries.len() % 4 != 0 {
        debug_assert_eq!(entries.len() % 4, 2);
        entries.extend_from_slice(&0u16.to_le_bytes());
    }

    let block_size = (8 + entries.len()) as u32;
    let mut block = Vec::with_capacity(block_size as usize);
    block.extend_from_slice(&0u32.to_le_bytes()); // page RVA 0 (PE headers)
    block.extend_from_slice(&block_size.to_le_bytes());
    block.extend_from_slice(&entries);

    // IMAGE_DYNAMIC_RELOCATION64 (Symbol: u64, BaseRelocSize: u32) + block
    let entry_size = (12 + block.len()) as u32;
    let mut dvrt = Vec::with_capacity(8 + entry_size as usize);
    dvrt.extend_from_slice(&1u32.to_le_bytes()); // Version = 1
    dvrt.extend_from_slice(&entry_size.to_le_bytes());
    dvrt.extend_from_slice(&DVRT_SYMBOL_ARM64X.to_le_bytes());
    dvrt.extend_from_slice(&block_size.to_le_bytes());
    dvrt.extend_from_slice(&block);
    dvrt
}

fn push_dvrt_value_u16(out: &mut Vec<u8>, page_offset: u16, value: u16) {
    debug_assert_eq!(page_offset & 1, 0);
    let rec = (page_offset & 0x0FFF) | (DVRT_FIXUP_VALUE << 12) | (DVRT_SIZE_2BYTES << 14);
    out.extend_from_slice(&rec.to_le_bytes());
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_dvrt_value_u32(out: &mut Vec<u8>, page_offset: u16, value: u32) {
    debug_assert_eq!(page_offset & 3, 0);
    let rec = (page_offset & 0x0FFF) | (DVRT_FIXUP_VALUE << 12) | (DVRT_SIZE_4BYTES << 14);
    out.extend_from_slice(&rec.to_le_bytes());
    out.extend_from_slice(&value.to_le_bytes());
}

fn build_import_block(
    base_rva: u32,
    class: PeClass,
    imports: &[ExtraImport],
) -> Result<BuiltImports, BuildError> {
    // Group imports by DLL name (case-preserving order of first appearance).
    let mut groups: Vec<(&str, Vec<&ImportSymbol>)> = Vec::new();
    for imp in imports {
        check_no_nul(&imp.dll)?;
        if let ImportSymbol::Name(n) = &imp.symbol {
            check_no_nul(n)?;
        }
        if let Some((_, syms)) = groups
            .iter_mut()
            .find(|(dll, _)| dll.eq_ignore_ascii_case(&imp.dll))
        {
            syms.push(&imp.symbol);
        } else {
            groups.push((imp.dll.as_str(), vec![&imp.symbol]));
        }
    }

    let thunk_size = match class {
        PeClass::Pe32 => 4usize,
        PeClass::Pe32Plus => 8usize,
    };

    let mut buf = Vec::new();

    // 1. IMAGE_IMPORT_DESCRIPTOR array + null terminator (20 bytes each).
    let desc_table_size = (groups.len() + 1) * 20;
    buf.resize(desc_table_size, 0);

    // 2. Contiguous IAT across all groups (so the IAT data directory covers everything),
    //    aligned to thunk_size.
    pad_to(&mut buf, thunk_size);
    let iat_start = buf.len();
    let mut group_iat_offsets = Vec::with_capacity(groups.len());
    for (_, syms) in &groups {
        group_iat_offsets.push(buf.len());
        buf.resize(buf.len() + (syms.len() + 1) * thunk_size, 0);
    }
    let iat_size = buf.len() - iat_start;

    // 3. ILT arrays matching each group's IAT.
    let mut group_ilt_offsets = Vec::with_capacity(groups.len());
    for (_, syms) in &groups {
        group_ilt_offsets.push(buf.len());
        buf.resize(buf.len() + (syms.len() + 1) * thunk_size, 0);
    }

    // 4. DLL names and IMAGE_IMPORT_BY_NAME entries, then patch descriptors/thunks.
    for (g_idx, (dll_name, syms)) in groups.iter().enumerate() {
        let dll_off = buf.len();
        buf.extend_from_slice(dll_name.as_bytes());
        buf.push(0);
        pad_to(&mut buf, 2);

        let ilt_off = group_ilt_offsets[g_idx];
        let iat_off = group_iat_offsets[g_idx];

        for (s_idx, sym) in syms.iter().enumerate() {
            let thunk_val: u64 = match sym {
                ImportSymbol::Ordinal(ord) => match class {
                    PeClass::Pe32 => (*ord as u64) | (1u64 << 31),
                    PeClass::Pe32Plus => (*ord as u64) | (1u64 << 63),
                },
                ImportSymbol::Name(name) => {
                    pad_to(&mut buf, 2);
                    let hint_off = buf.len();
                    buf.extend_from_slice(&0u16.to_le_bytes()); // hint
                    buf.extend_from_slice(name.as_bytes());
                    buf.push(0);
                    (base_rva as u64) + (hint_off as u64)
                }
            };

            let ilt_slot = ilt_off + s_idx * thunk_size;
            let iat_slot = iat_off + s_idx * thunk_size;
            match class {
                PeClass::Pe32 => {
                    write_u32(&mut buf, ilt_slot, thunk_val as u32);
                    write_u32(&mut buf, iat_slot, thunk_val as u32);
                }
                PeClass::Pe32Plus => {
                    write_u64(&mut buf, ilt_slot, thunk_val);
                    write_u64(&mut buf, iat_slot, thunk_val);
                }
            }
        }

        let desc_off = g_idx * 20;
        write_u32(&mut buf, desc_off, base_rva + ilt_off as u32);
        write_u32(&mut buf, desc_off + 12, base_rva + dll_off as u32);
        write_u32(&mut buf, desc_off + 16, base_rva + iat_off as u32);
    }

    pad_to(&mut buf, 16);

    Ok(BuiltImports {
        dir: DirEntry {
            rva: base_rva,
            size: desc_table_size as u32,
        },
        iat: DirEntry {
            rva: base_rva + iat_start as u32,
            size: iat_size as u32,
        },
        bytes: buf,
    })
}

fn build_export_block(
    base_rva: u32,
    exports: &ExportTable,
    proxy_target: &str,
) -> Result<BuiltExports, BuildError> {
    check_no_nul(proxy_target)?;
    if let Some(name) = &exports.dll_name {
        check_no_nul(name)?;
    }

    let num_functions = exports.slots.len();
    if num_functions > u16::MAX as usize {
        return Err(BuildError::TooManyExports);
    }

    // Collect (name, ordinal_index) pairs and sort lexically by byte order as required
    // by the PE binary search in LdrGetProcedureAddress.
    let mut named: Vec<(&str, u16)> = Vec::new();
    for (idx, slot) in exports.slots.iter().enumerate() {
        if let Some(slot) = slot {
            for name in &slot.names {
                check_no_nul(name)?;
                named.push((name.as_str(), idx as u16));
            }
        }
    }
    named.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

    let mut buf = Vec::new();
    let dir_off = 0usize;
    buf.resize(40, 0); // IMAGE_EXPORT_DIRECTORY

    let eat_off = buf.len();
    buf.resize(buf.len() + num_functions * 4, 0);

    let npt_off = buf.len();
    buf.resize(buf.len() + named.len() * 4, 0);

    let ord_off = buf.len();
    buf.resize(buf.len() + named.len() * 2, 0);

    for (i, &(name, ord_idx)) in named.iter().enumerate() {
        let name_off = buf.len();
        buf.extend_from_slice(name.as_bytes());
        buf.push(0);
        write_u32(&mut buf, npt_off + i * 4, base_rva + name_off as u32);
        write_u16(&mut buf, ord_off + i * 2, ord_idx);
    }

    for (idx, slot) in exports.slots.iter().enumerate() {
        let Some(slot) = slot else {
            // Preserve EAT hole (0 RVA) so ordinals stay aligned without inventing bogus forwards.
            continue;
        };
        let target_sym = if let Some(first_name) = slot.names.first() {
            format!("{proxy_target}.{first_name}")
        } else {
            let ordinal = exports.ordinal_base + idx as u32;
            format!("{proxy_target}.#{ordinal}")
        };
        let fwd_off = buf.len();
        buf.extend_from_slice(target_sym.as_bytes());
        buf.push(0);
        write_u32(&mut buf, eat_off + idx * 4, base_rva + fwd_off as u32);
    }

    let dll_name_rva = if let Some(dll_name) = &exports.dll_name {
        let off = buf.len();
        buf.extend_from_slice(dll_name.as_bytes());
        buf.push(0);
        base_rva + off as u32
    } else {
        0
    };

    pad_to(&mut buf, 16);

    // IMAGE_EXPORT_DIRECTORY layout:
    // +0x0C Name, +0x10 Base, +0x14 NumberOfFunctions, +0x18 NumberOfNames,
    // +0x1C AddressOfFunctions, +0x20 AddressOfNames, +0x24 AddressOfNameOrdinals
    write_u32(&mut buf, dir_off + 0x0C, dll_name_rva);
    write_u32(&mut buf, dir_off + 0x10, exports.ordinal_base);
    write_u32(&mut buf, dir_off + 0x14, num_functions as u32);
    write_u32(&mut buf, dir_off + 0x18, named.len() as u32);
    write_u32(
        &mut buf,
        dir_off + 0x1C,
        if num_functions > 0 {
            base_rva + eat_off as u32
        } else {
            0
        },
    );
    write_u32(
        &mut buf,
        dir_off + 0x20,
        if !named.is_empty() {
            base_rva + npt_off as u32
        } else {
            0
        },
    );
    write_u32(
        &mut buf,
        dir_off + 0x24,
        if !named.is_empty() {
            base_rva + ord_off as u32
        } else {
            0
        },
    );

    let size = u32::try_from(buf.len()).map_err(|_| BuildError::ImageTooLarge)?;
    Ok(BuiltExports {
        dir: DirEntry {
            rva: base_rva,
            size,
        },
        bytes: buf,
    })
}

struct SectionSpec {
    name: [u8; 8],
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_offset: u32,
    characteristics: u32,
}

fn build_pe_headers(
    arch: Arch,
    dirs: &[DirEntry; 16],
    sections: &[SectionSpec],
    size_of_image: u32,
    size_of_initialized_data: u32,
) -> Vec<u8> {
    let class = arch.pe_class();
    let opt_size = match class {
        PeClass::Pe32 => PE32_OPT_HEADER_SIZE,
        PeClass::Pe32Plus => PE32PLUS_OPT_HEADER_SIZE,
    };
    let raw_headers_end = (PE_OFFSET as usize) + 4 + 20 + (opt_size as usize) + sections.len() * 40;
    let header_len = align_up(raw_headers_end, FILE_ALIGN);
    let mut hdr = vec![0u8; header_len];

    // DOS header
    write_u16(&mut hdr, 0, DOS_MAGIC);
    write_u32(&mut hdr, 0x3C, PE_OFFSET);

    // PE signature
    let pe = PE_OFFSET as usize;
    write_u32(&mut hdr, pe, PE_SIGNATURE);

    // COFF header
    let coff = pe + 4;
    let characteristics = match class {
        PeClass::Pe32 => IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_32BIT_MACHINE | IMAGE_FILE_DLL,
        PeClass::Pe32Plus => {
            IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE | IMAGE_FILE_DLL
        }
    };
    write_u16(&mut hdr, coff, arch.machine());
    write_u16(&mut hdr, coff + 2, sections.len() as u16);
    write_u16(&mut hdr, coff + 16, opt_size);
    write_u16(&mut hdr, coff + 18, characteristics);

    // Optional header
    let opt = coff + 20;
    let data_dir_off = match class {
        PeClass::Pe32 => {
            write_u16(&mut hdr, opt, PE32_MAGIC);
            hdr[opt + 2] = 14; // MajorLinkerVersion
            write_u32(&mut hdr, opt + 8, size_of_initialized_data);
            write_u32(&mut hdr, opt + 20, FIRST_SECTION_RVA); // BaseOfCode
            write_u32(&mut hdr, opt + 24, FIRST_SECTION_RVA); // BaseOfData
            write_u32(&mut hdr, opt + 28, IMAGE_BASE_PE32);
            write_u32(&mut hdr, opt + 32, SECTION_ALIGN as u32);
            write_u32(&mut hdr, opt + 36, FILE_ALIGN as u32);
            write_u16(&mut hdr, opt + 40, 6); // MajorOperatingSystemVersion
            write_u16(&mut hdr, opt + 48, 5); // MajorSubsystemVersion
            write_u16(&mut hdr, opt + 50, 1); // MinorSubsystemVersion
            write_u32(&mut hdr, opt + 56, size_of_image);
            write_u32(&mut hdr, opt + 60, header_len as u32);
            write_u16(&mut hdr, opt + 68, IMAGE_SUBSYSTEM_WINDOWS_GUI);
            write_u16(
                &mut hdr,
                opt + 70,
                IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE | IMAGE_DLLCHARACTERISTICS_NX_COMPAT,
            );
            write_u32(&mut hdr, opt + 72, 0x10_0000);
            write_u32(&mut hdr, opt + 76, 0x1000);
            write_u32(&mut hdr, opt + 80, 0x10_0000);
            write_u32(&mut hdr, opt + 84, 0x1000);
            write_u32(&mut hdr, opt + 92, 16);
            opt + 96
        }
        PeClass::Pe32Plus => {
            write_u16(&mut hdr, opt, PE32PLUS_MAGIC);
            hdr[opt + 2] = 14;
            write_u32(&mut hdr, opt + 8, size_of_initialized_data);
            write_u32(&mut hdr, opt + 20, FIRST_SECTION_RVA); // BaseOfCode
            write_u64(&mut hdr, opt + 24, IMAGE_BASE_PE32PLUS);
            write_u32(&mut hdr, opt + 32, SECTION_ALIGN as u32);
            write_u32(&mut hdr, opt + 36, FILE_ALIGN as u32);
            write_u16(&mut hdr, opt + 40, 6); // MajorOperatingSystemVersion
            write_u16(&mut hdr, opt + 42, 2); // MinorOperatingSystemVersion
            write_u16(&mut hdr, opt + 48, 6); // MajorSubsystemVersion
            write_u16(&mut hdr, opt + 50, 2); // MinorSubsystemVersion
            write_u32(&mut hdr, opt + 56, size_of_image);
            write_u32(&mut hdr, opt + 60, header_len as u32);
            write_u16(&mut hdr, opt + 68, IMAGE_SUBSYSTEM_WINDOWS_GUI);
            write_u16(
                &mut hdr,
                opt + 70,
                IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA
                    | IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
                    | IMAGE_DLLCHARACTERISTICS_NX_COMPAT,
            );
            write_u64(&mut hdr, opt + 72, 0x10_0000);
            write_u64(&mut hdr, opt + 80, 0x1000);
            write_u64(&mut hdr, opt + 88, 0x10_0000);
            write_u64(&mut hdr, opt + 96, 0x1000);
            write_u32(&mut hdr, opt + 108, 16);
            debug_assert_eq!(opt + 112, OFF_PE32PLUS_DATA_DIRS);
            opt + 112
        }
    };

    for (i, d) in dirs.iter().enumerate() {
        write_u32(&mut hdr, data_dir_off + i * 8, d.rva);
        write_u32(&mut hdr, data_dir_off + i * 8 + 4, d.size);
    }

    let sec_base = opt + opt_size as usize;
    for (i, s) in sections.iter().enumerate() {
        let off = sec_base + i * 40;
        hdr[off..off + 8].copy_from_slice(&s.name);
        write_u32(&mut hdr, off + 8, s.virtual_size);
        write_u32(&mut hdr, off + 12, s.virtual_address);
        write_u32(&mut hdr, off + 16, s.raw_size);
        write_u32(&mut hdr, off + 20, s.raw_offset);
        write_u32(&mut hdr, off + 36, s.characteristics);
    }

    hdr
}

fn check_no_nul(s: &str) -> Result<(), BuildError> {
    if s.as_bytes().contains(&0) {
        return Err(BuildError::InteriorNul(s.to_string()));
    }
    Ok(())
}

fn section_rva(base: u32, offset: usize) -> Result<u32, BuildError> {
    let off = u32::try_from(offset).map_err(|_| BuildError::ImageTooLarge)?;
    base.checked_add(off).ok_or(BuildError::ImageTooLarge)
}

fn align_up(v: usize, align: usize) -> usize {
    debug_assert!(align.is_power_of_two());
    (v + align - 1) & !(align - 1)
}

fn align_up_u32(v: u32, align: usize) -> Result<u32, BuildError> {
    let a = align as u32;
    v.checked_add(a - 1)
        .map(|x| x & !(a - 1))
        .ok_or(BuildError::ImageTooLarge)
}

fn pad_to(buf: &mut Vec<u8>, align: usize) {
    let new_len = align_up(buf.len(), align);
    buf.resize(new_len, 0);
}

fn write_u16(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

fn write_u32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn write_u64(buf: &mut [u8], off: usize, val: u64) {
    buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe_read::{parse_exports, ExportSlot};

    fn sample_exports(dll_name: &str, names: &[Option<&str>], base: u32) -> ExportTable {
        ExportTable {
            dll_name: Some(dll_name.to_string()),
            ordinal_base: base,
            slots: names
                .iter()
                .map(|n| match n {
                    Some("") => Some(ExportSlot { names: vec![] }),
                    Some(name) => Some(ExportSlot {
                        names: vec![(*name).to_string()],
                    }),
                    None => None,
                })
                .collect(),
        }
    }

    #[test]
    fn roundtrip_pe32_x86_with_holes_and_ordinals() {
        let exports = sample_exports(
            "sample.dll",
            &[Some("Zeta"), None, Some(""), Some("Alpha")],
            5,
        );
        let bytes = build_proxy_dll(&ProxySpec {
            target: Target::Single(Arch::X86),
            default_view: ProxyViewSpec {
                exports: exports.clone(),
                proxy_target: "real_sample".into(),
                imports: vec![ExtraImport {
                    dll: "mod_x86.dll".into(),
                    symbol: ImportSymbol::Ordinal(7),
                }],
            },
            alternate_view: None,
        })
        .unwrap();

        let parsed = parse_exports(&bytes).unwrap();
        assert_eq!(parsed.default_arch, Arch::X86);
        assert_eq!(parsed.alternate, None);
        assert_eq!(parsed.default, exports);
    }

    #[test]
    fn roundtrip_x64x_hybrid_with_distinct_exports() {
        let x64_exp = sample_exports("sample.dll", &[Some("Foo"), Some("Bar")], 1);
        let arm64_exp = sample_exports("sample.dll", &[Some("Bar"), Some("Foo"), Some("ArmOnly")], 1);

        let bytes = build_proxy_dll(&ProxySpec {
            target: Target::X64X,
            default_view: ProxyViewSpec {
                exports: x64_exp.clone(),
                proxy_target: "target_x64".into(),
                imports: vec![ExtraImport {
                    dll: "mod_x64.dll".into(),
                    symbol: ImportSymbol::Name("Dummy".into()),
                }],
            },
            alternate_view: Some(ProxyViewSpec {
                exports: arm64_exp.clone(),
                proxy_target: "target_arm64".into(),
                imports: vec![ExtraImport {
                    dll: "mod_arm64.dll".into(),
                    symbol: ImportSymbol::Name("Dummy".into()),
                }],
            }),
        })
        .unwrap();

        let parsed = parse_exports(&bytes).unwrap();
        assert_eq!(parsed.default_arch, Arch::X64);
        assert_eq!(parsed.default, x64_exp);
        let (alt_arch, alt_parsed) = parsed.alternate.expect("expected hybrid alt view");
        assert_eq!(alt_arch, Arch::Arm64);
        assert_eq!(alt_parsed, arm64_exp);
    }

    #[test]
    fn roundtrip_arm64x_hybrid() {
        let arm64_exp = sample_exports("sample.dll", &[Some("One")], 1);
        let x64_exp = sample_exports("sample.dll", &[Some("One"), Some("Two")], 1);

        let bytes = build_proxy_dll(&ProxySpec {
            target: Target::Arm64X,
            default_view: ProxyViewSpec {
                exports: arm64_exp.clone(),
                proxy_target: "target_arm64".into(),
                imports: vec![],
            },
            alternate_view: Some(ProxyViewSpec {
                exports: x64_exp.clone(),
                proxy_target: "target_x64".into(),
                imports: vec![],
            }),
        })
        .unwrap();

        let parsed = parse_exports(&bytes).unwrap();
        assert_eq!(parsed.default_arch, Arch::Arm64);
        assert_eq!(parsed.default, arm64_exp);
        let (alt_arch, alt_parsed) = parsed.alternate.expect("expected hybrid alt view");
        assert_eq!(alt_arch, Arch::X64);
        assert_eq!(alt_parsed, x64_exp);
    }
}
