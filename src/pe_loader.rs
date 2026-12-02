use crate::abi_trampoline::GuestThunks;
use std::{
    error::Error,
    fs,
    io::{self, ErrorKind},
    path::Path,
    ptr::{self, NonNull},
};

const PE32_PLUS: u16 = 0x020b;
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_FILE_MACHINE_I386: u16 = 0x014c;
const IMAGE_DIRECTORY_ENTRY_IMPORT: usize = 1;
const IMAGE_DIRECTORY_ENTRY_BASERELOC: usize = 5;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
const IMAGE_REL_BASED_ABSOLUTE: u16 = 0;
const IMAGE_REL_BASED_DIR64: u16 = 10;
const MAP_FIXED_NOREPLACE_LINUX: i32 = 0x100000;

#[derive(Clone, Copy)]
struct DataDirectory {
    rva: u32,
    size: u32,
}

#[derive(Clone, Copy)]
struct Section {
    virtual_address: u32,
    virtual_size: u32,
    raw_offset: u32,
    raw_size: u32,
    characteristics: u32,
}

pub struct PeImage {
    map: NonNull<u8>,
    map_len: usize,
    image_size: usize,
    entry_rva: u32,
    sections: Vec<Section>,
    directories: Vec<DataDirectory>,
}

impl PeImage {
    pub fn load(path: &Path) -> Result<Self, Box<dyn Error>> {
        let file = fs::read(path)?;
        Self::from_bytes(&file)
    }

    fn from_bytes(file: &[u8]) -> Result<Self, Box<dyn Error>> {
        if file.len() < 0x40 || read_u16(file, 0)? != 0x5a4d {
            return Err(invalid("missing DOS MZ header"));
        }
        let pe_offset = read_u32(file, 0x3c)? as usize;
        if read_u32(file, pe_offset)? != 0x0000_4550 {
            return Err(invalid("missing PE signature"));
        }
        let coff = pe_offset.checked_add(4).ok_or("PE offset overflow")?;
        let machine = read_u16(file, coff)?;
        if machine != IMAGE_FILE_MACHINE_AMD64 {
            if machine == IMAGE_FILE_MACHINE_I386 {
                return Err(Box::new(UnsupportedMachine(machine)));
            }
            return Err(invalid(format!("unsupported PE machine {machine:#06x}")));
        }
        let section_count = read_u16(file, coff + 2)? as usize;
        if section_count == 0 || section_count > 96 {
            return Err(invalid("invalid PE section count"));
        }
        let optional_size = read_u16(file, coff + 16)? as usize;
        let optional = coff.checked_add(20).ok_or("COFF offset overflow")?;
        if optional_size < 112 || read_u16(file, optional)? != PE32_PLUS {
            return Err(invalid("PE optional header is not PE32+"));
        }
        ensure_file_range(file, optional, optional_size)?;

        let entry_rva = read_u32(file, optional + 16)?;
        let preferred_base = read_u64(file, optional + 24)?;
        let section_alignment = read_u32(file, optional + 32)? as usize;
        let file_alignment = read_u32(file, optional + 36)? as usize;
        let image_size = read_u32(file, optional + 56)? as usize;
        let headers_size = read_u32(file, optional + 60)? as usize;
        let directory_count = (read_u32(file, optional + 108)? as usize).min(16);
        if section_alignment == 0
            || file_alignment == 0
            || !section_alignment.is_power_of_two()
            || !file_alignment.is_power_of_two()
            || image_size == 0
            || headers_size == 0
            || headers_size > image_size
            || entry_rva as usize >= image_size
        {
            return Err(invalid("invalid PE image geometry"));
        }

        let directory_start = optional
            .checked_add(112)
            .ok_or("directory offset overflow")?;
        if directory_count > optional_size.saturating_sub(112) / 8 {
            return Err(invalid("data directories exceed optional header"));
        }
        let mut directories = Vec::with_capacity(directory_count);
        for index in 0..directory_count {
            directories.push(DataDirectory {
                rva: read_u32(file, directory_start + index * 8)?,
                size: read_u32(file, directory_start + index * 8 + 4)?,
            });
        }

        let section_table = optional
            .checked_add(optional_size)
            .ok_or("section table offset overflow")?;
        ensure_file_range(file, section_table, section_count * 40)?;
        let mut sections = Vec::with_capacity(section_count);
        for index in 0..section_count {
            let at = section_table + index * 40;
            let section = Section {
                virtual_size: read_u32(file, at + 8)?,
                virtual_address: read_u32(file, at + 12)?,
                raw_size: read_u32(file, at + 16)?,
                raw_offset: read_u32(file, at + 20)?,
                characteristics: read_u32(file, at + 36)?,
            };
            let span = (section.virtual_size as usize).max(section.raw_size as usize);
            let end = (section.virtual_address as usize)
                .checked_add(span)
                .ok_or("section range overflow")?;
            if end > image_size {
                return Err(invalid("section extends past SizeOfImage"));
            }
            ensure_file_range(file, section.raw_offset as usize, section.raw_size as usize)?;
            sections.push(section);
        }

        if headers_size > file.len() {
            return Err(invalid("SizeOfHeaders exceeds file size"));
        }
        // Check the import table while it is still backed by the file buffer.
        // Unsupported programs can fall back to Wine before allocating and
        // populating a second, SizeOfImage-sized mapping.
        preflight_imports(file, headers_size, image_size, &sections, &directories)?;

        let page = page_size()?;
        let map_len = align_up(image_size, page).ok_or("image mapping size overflow")?;
        let reloc_dir = directories
            .get(IMAGE_DIRECTORY_ENTRY_BASERELOC)
            .copied()
            .unwrap_or(DataDirectory { rva: 0, size: 0 });

        // Prefer the PE image's declared base. This also permits valid
        // position-independent PE files with an empty relocation directory.
        // MAP_FIXED_NOREPLACE fails safely if another mapping owns that range.
        let preferred = usize::try_from(preferred_base).ok();
        let mut map = ptr::null_mut();
        if let Some(address) = preferred {
            if address % page == 0 {
                // SAFETY: address is only a hint protected by NOREPLACE; the
                // kernel will not replace any existing mapping.
                let candidate = unsafe {
                    libc::mmap(
                        address as *mut libc::c_void,
                        map_len,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | MAP_FIXED_NOREPLACE_LINUX,
                        -1,
                        0,
                    )
                };
                if candidate != libc::MAP_FAILED {
                    map = candidate;
                }
            }
        }
        if map.is_null() {
            if reloc_dir.rva == 0 || reloc_dir.size == 0 {
                return Err(invalid(
                    "preferred image base is unavailable and PE has no relocations",
                ));
            }
            // SAFETY: anonymous private mapping; the returned range is owned
            // by this object and checked for MAP_FAILED below.
            map = unsafe {
                libc::mmap(
                    ptr::null_mut(),
                    map_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if map == libc::MAP_FAILED {
                return Err(io::Error::last_os_error().into());
            }
        }
        let map = NonNull::new(map.cast::<u8>()).ok_or("mmap returned null")?;
        let mut image = Self {
            map,
            map_len,
            image_size,
            entry_rva,
            sections,
            directories,
        };

        // SAFETY: destination is the writable image mapping and all source and
        // destination ranges were checked above.
        unsafe {
            ptr::copy_nonoverlapping(file.as_ptr(), image.map.as_ptr(), headers_size);
            for section in &image.sections {
                if section.raw_size != 0 {
                    ptr::copy_nonoverlapping(
                        file.as_ptr().add(section.raw_offset as usize),
                        image.map.as_ptr().add(section.virtual_address as usize),
                        section.raw_size as usize,
                    );
                }
            }
        }
        image.apply_relocations(preferred_base)?;
        Ok(image)
    }

    pub fn base(&self) -> *mut u8 {
        self.map.as_ptr()
    }

    pub fn entry(&self) -> *mut u8 {
        // SAFETY: entry_rva was checked to be inside the mapped image.
        unsafe { self.map.as_ptr().add(self.entry_rva as usize) }
    }

    pub fn range(&self) -> (usize, usize) {
        (self.map.as_ptr() as usize, self.image_size)
    }

    pub fn resolve_imports(&mut self, thunks: &GuestThunks) -> Result<(), Box<dyn Error>> {
        let directory = self
            .directories
            .get(IMAGE_DIRECTORY_ENTRY_IMPORT)
            .copied()
            .unwrap_or(DataDirectory { rva: 0, size: 0 });
        if directory.rva == 0 || directory.size == 0 {
            return Ok(());
        }
        self.check_rva_range(directory.rva, directory.size as usize)?;
        let end = directory.rva as usize + directory.size as usize;
        let mut descriptor = directory.rva as usize;
        let mut terminated = false;
        while descriptor + 20 <= end {
            let original_thunk = self.read_u32_rva(descriptor)? as usize;
            let name_rva = self.read_u32_rva(descriptor + 12)?;
            let first_thunk = self.read_u32_rva(descriptor + 16)? as usize;
            if original_thunk == 0 && name_rva == 0 && first_thunk == 0 {
                terminated = true;
                break;
            }
            let dll = self
                .read_c_string(name_rva as usize, 128)?
                .to_ascii_lowercase();
            let source = if original_thunk != 0 {
                original_thunk
            } else {
                first_thunk
            };
            let mut slot = 0usize;
            loop {
                let source_rva = source.checked_add(slot * 8).ok_or("thunk RVA overflow")?;
                let value = self.read_u64_rva(source_rva)?;
                if value == 0 {
                    break;
                }
                if value & (1u64 << 63) != 0 {
                    return Err(invalid("ordinal imports are not supported"));
                }
                let name_rva = (value as usize)
                    .checked_add(2)
                    .ok_or("import name RVA overflow")?;
                let import_name = self.read_c_string(name_rva, 256)?;
                let address = thunks
                    .resolve(&dll, &import_name)
                    .ok_or_else(|| invalid(format!("unsupported import {dll}!{import_name}")))?;
                let target_rva = first_thunk
                    .checked_add(slot * 8)
                    .ok_or("IAT RVA overflow")?;
                self.write_u64_rva(target_rva, address as u64)?;
                slot += 1;
                if slot > self.image_size / 8 {
                    return Err(invalid("unterminated import thunk array"));
                }
            }
            descriptor += 20;
        }
        if !terminated {
            return Err(invalid("unterminated import descriptor array"));
        }
        Ok(())
    }

    pub fn protect_sections(&self) -> Result<(), Box<dyn Error>> {
        let page = page_size()?;
        let pages = self.map_len / page;
        let mut permissions = vec![libc::PROT_NONE; pages];
        self.mark_pages(
            &mut permissions,
            0,
            self.header_size_from_image()?,
            libc::PROT_READ,
        )?;
        for section in &self.sections {
            let start = section.virtual_address as usize;
            let span = (section.virtual_size as usize).max(section.raw_size as usize);
            if span == 0 {
                continue;
            }
            let mut prot = 0;
            if section.characteristics & IMAGE_SCN_MEM_READ != 0 {
                prot |= libc::PROT_READ;
            }
            if section.characteristics & IMAGE_SCN_MEM_WRITE != 0 {
                prot |= libc::PROT_WRITE;
            }
            if section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0 {
                prot |= libc::PROT_EXEC;
            }
            self.mark_pages(&mut permissions, start, span, prot)?;
        }

        let mut page_index = 0;
        while page_index < pages {
            let prot = permissions[page_index];
            let mut end = page_index + 1;
            while end < pages && permissions[end] == prot {
                end += 1;
            }
            // SAFETY: page range lies inside the owned image mapping.
            let result = unsafe {
                libc::mprotect(
                    self.map.as_ptr().add(page_index * page).cast(),
                    (end - page_index) * page,
                    prot,
                )
            };
            if result != 0 {
                return Err(io::Error::last_os_error().into());
            }
            page_index = end;
        }
        if self.page_protection(self.entry_rva as usize)? & libc::PROT_EXEC == 0 {
            return Err(invalid("PE entry point is not in an executable section"));
        }
        Ok(())
    }

    fn apply_relocations(&mut self, preferred_base: u64) -> Result<(), Box<dyn Error>> {
        let directory = self
            .directories
            .get(IMAGE_DIRECTORY_ENTRY_BASERELOC)
            .copied()
            .unwrap_or(DataDirectory { rva: 0, size: 0 });
        let delta = (self.map.as_ptr() as i128) - (preferred_base as i128);
        if delta == 0 {
            return Ok(());
        }
        if directory.rva == 0 || directory.size == 0 {
            return Err(invalid(
                "image was not loaded at preferred base and has no relocations",
            ));
        }
        self.check_rva_range(directory.rva, directory.size as usize)?;
        let dir_start = directory.rva as usize;
        let dir_end = dir_start + directory.size as usize;
        let mut cursor = dir_start;
        while cursor < dir_end {
            if cursor + 8 > dir_end {
                return Err(invalid("truncated base relocation block"));
            }
            let page_rva = self.read_u32_rva(cursor)? as usize;
            let block_size = self.read_u32_rva(cursor + 4)? as usize;
            if block_size < 8 || block_size % 2 != 0 || cursor + block_size > dir_end {
                return Err(invalid("invalid base relocation block size"));
            }
            let entries = (block_size - 8) / 2;
            for index in 0..entries {
                let item = self.read_u16_rva(cursor + 8 + index * 2)?;
                let kind = item >> 12;
                let offset = (item & 0x0fff) as usize;
                match kind {
                    IMAGE_REL_BASED_ABSOLUTE => {}
                    IMAGE_REL_BASED_DIR64 => {
                        let target = page_rva
                            .checked_add(offset)
                            .ok_or("relocation RVA overflow")?;
                        let old = self.read_u64_rva(target)?;
                        self.write_u64_rva(target, old.wrapping_add(delta as i64 as u64))?;
                    }
                    _ => return Err(invalid(format!("unsupported relocation type {kind}"))),
                }
            }
            cursor += block_size;
        }
        Ok(())
    }

    fn header_size_from_image(&self) -> Result<usize, Box<dyn Error>> {
        self.read_u32_rva(0x3c)
            .and_then(|pe| self.read_u32_rva(pe as usize + 24 + 60))
            .map(|value| value as usize)
    }

    fn mark_pages(
        &self,
        pages: &mut [i32],
        start: usize,
        len: usize,
        prot: i32,
    ) -> Result<(), Box<dyn Error>> {
        let end = start.checked_add(len).ok_or("page range overflow")?;
        if end > self.map_len {
            return Err(invalid("protection range exceeds image mapping"));
        }
        if len == 0 {
            return Ok(());
        }
        let page = page_size()?;
        let first = start / page;
        let last = (end - 1) / page;
        for permission in &mut pages[first..=last] {
            *permission |= prot;
        }
        Ok(())
    }

    fn page_protection(&self, rva: usize) -> Result<i32, Box<dyn Error>> {
        if rva >= self.map_len {
            return Err(invalid("RVA outside image mapping"));
        }
        // Used only after protect_sections; a small temporary page map is
        // avoided by checking the containing section's characteristics.
        let mut prot = if rva < self.header_size_from_image()? {
            libc::PROT_READ
        } else {
            libc::PROT_NONE
        };
        let page = page_size()?;
        let page_start = rva / page * page;
        let page_end = page_start + page;
        for section in &self.sections {
            let start = section.virtual_address as usize;
            let span = (section.virtual_size as usize).max(section.raw_size as usize);
            if start < page_end && start.saturating_add(span) > page_start {
                if section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0 {
                    prot |= libc::PROT_EXEC;
                }
                if section.characteristics & IMAGE_SCN_MEM_READ != 0 {
                    prot |= libc::PROT_READ;
                }
                if section.characteristics & IMAGE_SCN_MEM_WRITE != 0 {
                    prot |= libc::PROT_WRITE;
                }
            }
        }
        Ok(prot)
    }

    fn check_rva_range(&self, rva: u32, len: usize) -> Result<(), Box<dyn Error>> {
        let start = rva as usize;
        let end = start.checked_add(len).ok_or("RVA range overflow")?;
        if end > self.image_size {
            return Err(invalid("RVA range exceeds image"));
        }
        Ok(())
    }

    fn read_u16_rva(&self, rva: usize) -> Result<u16, Box<dyn Error>> {
        self.check_rva_range(u32::try_from(rva).map_err(|_| "RVA too large")?, 2)?;
        // SAFETY: checked mapped range, read is unaligned and from the image.
        Ok(unsafe { ptr::read_unaligned(self.map.as_ptr().add(rva).cast::<u16>()) })
    }

    fn read_u32_rva(&self, rva: usize) -> Result<u32, Box<dyn Error>> {
        self.check_rva_range(u32::try_from(rva).map_err(|_| "RVA too large")?, 4)?;
        // SAFETY: checked mapped range, read is unaligned and from the image.
        Ok(unsafe { ptr::read_unaligned(self.map.as_ptr().add(rva).cast::<u32>()) })
    }

    fn read_u64_rva(&self, rva: usize) -> Result<u64, Box<dyn Error>> {
        self.check_rva_range(u32::try_from(rva).map_err(|_| "RVA too large")?, 8)?;
        // SAFETY: checked mapped range, read is unaligned and from the image.
        Ok(unsafe { ptr::read_unaligned(self.map.as_ptr().add(rva).cast::<u64>()) })
    }

    fn write_u64_rva(&mut self, rva: usize, value: u64) -> Result<(), Box<dyn Error>> {
        self.check_rva_range(u32::try_from(rva).map_err(|_| "RVA too large")?, 8)?;
        // SAFETY: image is still writable during loading/import resolution.
        unsafe { ptr::write_unaligned(self.map.as_ptr().add(rva).cast::<u64>(), value) };
        Ok(())
    }

    fn read_c_string(&self, rva: usize, max: usize) -> Result<String, Box<dyn Error>> {
        if rva >= self.image_size {
            return Err(invalid("string RVA outside image"));
        }
        let limit = max.min(self.image_size - rva);
        // SAFETY: the maximum byte range is contained by the image mapping.
        let bytes = unsafe { std::slice::from_raw_parts(self.map.as_ptr().add(rva), limit) };
        let length = bytes
            .iter()
            .position(|&byte| byte == 0)
            .ok_or_else(|| invalid("unterminated PE string"))?;
        let text = std::str::from_utf8(&bytes[..length])?;
        Ok(text.to_owned())
    }
}

impl Drop for PeImage {
    fn drop(&mut self) {
        // SAFETY: this object exclusively owns the mapping created by mmap.
        unsafe { libc::munmap(self.map.as_ptr().cast(), self.map_len) };
    }
}

fn preflight_imports(
    file: &[u8],
    headers_size: usize,
    image_size: usize,
    sections: &[Section],
    directories: &[DataDirectory],
) -> Result<(), Box<dyn Error>> {
    let directory = directories
        .get(IMAGE_DIRECTORY_ENTRY_IMPORT)
        .copied()
        .unwrap_or(DataDirectory { rva: 0, size: 0 });
    if directory.rva == 0 && directory.size == 0 {
        return Ok(());
    }
    if directory.rva == 0 || directory.size < 20 {
        return Err(invalid("invalid PE import directory"));
    }
    let directory_start = directory.rva as usize;
    let directory_end = directory_start
        .checked_add(directory.size as usize)
        .ok_or("import directory range overflow")?;
    if directory_end > image_size {
        return Err(invalid("import directory exceeds SizeOfImage"));
    }

    let mut descriptor_rva = directory_start;
    let mut descriptors_terminated = false;
    while descriptor_rva
        .checked_add(20)
        .is_some_and(|end| end <= directory_end)
    {
        let descriptor_offset =
            rva_to_file_offset(file, headers_size, sections, descriptor_rva, 20)?;
        let original_thunk = read_u32(file, descriptor_offset)? as usize;
        let dll_name_rva = read_u32(file, descriptor_offset + 12)? as usize;
        let first_thunk = read_u32(file, descriptor_offset + 16)? as usize;
        if original_thunk == 0 && dll_name_rva == 0 && first_thunk == 0 {
            descriptors_terminated = true;
            break;
        }
        if dll_name_rva == 0 || first_thunk == 0 {
            return Err(invalid("incomplete PE import descriptor"));
        }
        let dll = read_c_string_at_rva(file, headers_size, sections, dll_name_rva, 128)?
            .to_ascii_lowercase();
        let lookup_rva = if original_thunk != 0 {
            original_thunk
        } else {
            first_thunk
        };
        let mut imports_terminated = false;
        for slot in 0..=image_size / 8 {
            let slot_offset = slot.checked_mul(8).ok_or("import slot offset overflow")?;
            let name_entry_rva = lookup_rva
                .checked_add(slot_offset)
                .ok_or("import thunk RVA overflow")?;
            let name_entry_offset =
                rva_to_file_offset(file, headers_size, sections, name_entry_rva, 8)?;
            let entry = read_u64(file, name_entry_offset)?;
            if entry == 0 {
                imports_terminated = true;
                break;
            }
            if entry & (1u64 << 63) != 0 {
                return Err(Box::new(UnsupportedImport(
                    "ordinal imports are not supported by SUD".to_owned(),
                )));
            }
            if entry > u32::MAX as u64 {
                return Err(invalid("invalid PE import name RVA"));
            }
            let import_name_rva = (entry as usize)
                .checked_add(2)
                .ok_or("import name RVA overflow")?;
            let import_name =
                read_c_string_at_rva(file, headers_size, sections, import_name_rva, 256)?;
            if !GuestThunks::supports(&dll, &import_name) {
                return Err(Box::new(UnsupportedImport(format!(
                    "unsupported import {dll}!{import_name}"
                ))));
            }
            if slot >= image_size / 8 {
                break;
            }
        }
        if !imports_terminated {
            return Err(invalid("unterminated PE import thunk array"));
        }
        descriptor_rva = descriptor_rva
            .checked_add(20)
            .ok_or("import descriptor offset overflow")?;
    }
    if !descriptors_terminated {
        return Err(invalid("unterminated PE import descriptor array"));
    }
    Ok(())
}

fn rva_to_file_offset(
    file: &[u8],
    headers_size: usize,
    sections: &[Section],
    rva: usize,
    size: usize,
) -> Result<usize, Box<dyn Error>> {
    let end = rva.checked_add(size).ok_or("RVA range overflow")?;
    if rva < headers_size && end <= headers_size && end <= file.len() {
        return Ok(rva);
    }
    for section in sections {
        let start = section.virtual_address as usize;
        let Some(delta) = rva.checked_sub(start) else {
            continue;
        };
        let Some(delta_end) = delta.checked_add(size) else {
            continue;
        };
        if delta_end <= section.raw_size as usize {
            let offset = (section.raw_offset as usize)
                .checked_add(delta)
                .ok_or("section file offset overflow")?;
            ensure_file_range(file, offset, size)?;
            return Ok(offset);
        }
    }
    Err(invalid("PE import RVA does not map to file data"))
}

fn read_c_string_at_rva(
    file: &[u8],
    headers_size: usize,
    sections: &[Section],
    rva: usize,
    max: usize,
) -> Result<String, Box<dyn Error>> {
    let mut bytes = Vec::with_capacity(max.min(64));
    for index in 0..max {
        let at_rva = rva.checked_add(index).ok_or("string RVA overflow")?;
        let offset = rva_to_file_offset(file, headers_size, sections, at_rva, 1)?;
        let byte = *file
            .get(offset)
            .ok_or_else(|| invalid("truncated PE string"))?;
        if byte == 0 {
            return Ok(std::str::from_utf8(&bytes)?.to_owned());
        }
        bytes.push(byte);
    }
    Err(invalid("unterminated PE import string"))
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, Box<dyn Error>> {
    let slice = file_range(bytes, offset, 2)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, Box<dyn Error>> {
    let slice = file_range(bytes, offset, 4)?;
    Ok(u32::from_le_bytes(slice.try_into()?))
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, Box<dyn Error>> {
    let slice = file_range(bytes, offset, 8)?;
    Ok(u64::from_le_bytes(slice.try_into()?))
}

fn file_range(bytes: &[u8], offset: usize, len: usize) -> Result<&[u8], Box<dyn Error>> {
    let end = offset.checked_add(len).ok_or("file offset overflow")?;
    bytes
        .get(offset..end)
        .ok_or_else(|| invalid("truncated PE file"))
}

fn ensure_file_range(bytes: &[u8], offset: usize, len: usize) -> Result<(), Box<dyn Error>> {
    file_range(bytes, offset, len).map(|_| ())
}

fn align_up(value: usize, align: usize) -> Option<usize> {
    value.checked_add(align - 1).map(|v| v & !(align - 1))
}

fn page_size() -> Result<usize, Box<dyn Error>> {
    // SAFETY: sysconf has no pointer arguments.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if size <= 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(size as usize)
}

fn invalid(message: impl Into<String>) -> Box<dyn Error> {
    Box::new(io::Error::new(ErrorKind::InvalidData, message.into()))
}

#[derive(Debug)]
pub struct UnsupportedMachine(pub u16);

impl std::fmt::Display for UnsupportedMachine {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "PE machine {:#06x} is not AMD64", self.0)
    }
}

impl Error for UnsupportedMachine {}

#[derive(Debug)]
pub struct UnsupportedImport(pub String);

impl std::fmt::Display for UnsupportedImport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for UnsupportedImport {}
