//! Native UF2/ELF header, sector, and signed-metadata validation and BOOTSEL mass-storage transfer.

use rustix::fs::{self as fs_at, CWD, Mode, OFlags};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub const UF2_MAGIC_START0: u32 = 0x0A32_4655;
pub const UF2_MAGIC_START1: u32 = 0x9E5D_5157;
pub const UF2_MAGIC_END: u32 = 0x0AB1_6F30;
pub const UF2_BLOCK_SIZE: usize = 512;
pub const UF2_FLAGS_FAMILY_ID_PRESENT: u32 = 0x0000_2000;
pub const UF2_FAMILY_RP2350_ARM_S: u32 = 0xE48B_FF59;
pub const UF2_PAGE_SIZE: u32 = 256;
pub const FLASH_SECTOR_SIZE: u32 = 4096;
pub const MAX_UF2_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_ELF_BYTES: usize = 16 * 1024 * 1024;
pub const FIRMWARE_START: u32 = 0x1000_0000;
pub const FIRMWARE_END: u32 = 0x1010_0000;
pub const STATE_END: u32 = 0x1030_8000;
const SRAM_START: u32 = 0x2000_0000;
const SRAM_END: u32 = 0x2008_2000;

const RP2350_USB_VENDOR: &str = "2e8a";
const RP2350_BOOTSEL_PRODUCT: &str = "000f";
const INFO_UF2_NAME: &str = "INFO_UF2.TXT";
const INFO_UF2_MAX_BYTES: usize = 4096;
const NO_BOOTSEL_MSG: &str =
    "no RP2350 BOOTSEL mass-storage device found (hold BOOTSEL and replug)";
const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const CREATE_EXCLUSIVE_FLAGS: OFlags = OFlags::WRONLY
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

#[derive(Clone, Debug)]
pub struct MountProbe {
    pub usb_devices: PathBuf,
    pub block_devices: PathBuf,
    pub mountinfo: PathBuf,
    pub fdinfo: PathBuf,
}

impl MountProbe {
    pub fn system() -> Self {
        Self {
            usb_devices: PathBuf::from("/sys/bus/usb/devices"),
            block_devices: PathBuf::from("/sys/dev/block"),
            mountinfo: PathBuf::from("/proc/self/mountinfo"),
            fdinfo: PathBuf::from("/proc/self/fdinfo"),
        }
    }
}

#[derive(Debug)]
pub struct BootselMount {
    path: PathBuf,
    dir: File,
    mount_id: String,
    device: String,
    probe: MountProbe,
}

impl BootselMount {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn verify(&self) -> Result<(), String> {
        let pinned = self
            .dir
            .metadata()
            .map_err(|_| "verified BOOTSEL mount detached or replaced".to_owned())?;
        let current = fs::symlink_metadata(&self.path)
            .map_err(|_| "verified BOOTSEL mount detached or replaced".to_owned())?;
        let attached = current.file_type().is_dir()
            && (current.dev(), current.ino()) == (pinned.dev(), pinned.ino())
            && dev_id(pinned.dev()) == self.device
            && mount_attached(
                &self.probe.mountinfo,
                &self.mount_id,
                &self.device,
                &self.path,
            )
            .unwrap_or(false);
        if !attached {
            return Err("verified BOOTSEL mount detached or replaced".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct UsbDevice {
    path: PathBuf,
    busnum: u16,
    devnum: u16,
}

pub fn parse_uf2_pages(bytes: &[u8]) -> Result<BTreeMap<u32, [u8; 256]>, String> {
    if bytes.is_empty()
        || bytes.len() > MAX_UF2_BYTES
        || !bytes.len().is_multiple_of(UF2_BLOCK_SIZE)
    {
        return Err("UF2 length must be a non-zero multiple of 512 bytes (<= 4 MiB)".into());
    }
    let blocks = bytes.len() / UF2_BLOCK_SIZE;
    let mut pages = BTreeMap::new();
    for (idx, chunk) in bytes.as_chunks::<UF2_BLOCK_SIZE>().0.iter().enumerate() {
        let m0 = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
        let m1 = u32::from_le_bytes(chunk[4..8].try_into().unwrap());
        let flags = u32::from_le_bytes(chunk[8..12].try_into().unwrap());
        let target_addr = u32::from_le_bytes(chunk[12..16].try_into().unwrap());
        let payload_size = u32::from_le_bytes(chunk[16..20].try_into().unwrap());
        let block_no = u32::from_le_bytes(chunk[20..24].try_into().unwrap());
        let num_blocks = u32::from_le_bytes(chunk[24..28].try_into().unwrap());
        let family_id = u32::from_le_bytes(chunk[28..32].try_into().unwrap());
        let mend = u32::from_le_bytes(chunk[508..512].try_into().unwrap());

        if m0 != UF2_MAGIC_START0 || m1 != UF2_MAGIC_START1 || mend != UF2_MAGIC_END {
            return Err(format!("invalid UF2 magic in block {idx}"));
        }
        if flags != UF2_FLAGS_FAMILY_ID_PRESENT {
            return Err(format!(
                "invalid UF2 flags 0x{flags:08x} in block {idx} (expected 0x{UF2_FLAGS_FAMILY_ID_PRESENT:08x})"
            ));
        }
        if family_id != UF2_FAMILY_RP2350_ARM_S {
            return Err(format!(
                "invalid UF2 family_id 0x{family_id:08x} in block {idx} (expected RP2350 ARM-S 0x{UF2_FAMILY_RP2350_ARM_S:08x})"
            ));
        }
        if payload_size != UF2_PAGE_SIZE {
            return Err(format!(
                "invalid UF2 payload_size {payload_size} in block {idx} (expected {UF2_PAGE_SIZE})"
            ));
        }
        if block_no as usize != idx || num_blocks as usize != blocks {
            return Err(format!("UF2 block sequence mismatch at {idx}"));
        }
        if !target_addr.is_multiple_of(UF2_PAGE_SIZE) {
            return Err(format!(
                "unaligned UF2 target_addr 0x{target_addr:08x} in block {idx} (must be 256-byte aligned)"
            ));
        }
        if !(FIRMWARE_START..FIRMWARE_END).contains(&target_addr) {
            return Err(format!(
                "UF2 target_addr 0x{target_addr:08x} outside RP2350 firmware partition [0x{FIRMWARE_START:08x}, 0x{FIRMWARE_END:08x})"
            ));
        }
        if chunk[288..508].iter().any(|&b| b != 0) {
            return Err(format!(
                "non-zero UF2 padding bytes in block {idx} at 0x{target_addr:08x}"
            ));
        }
        let page: [u8; 256] = chunk[32..288].try_into().unwrap();
        if pages.insert(target_addr, page).is_some() {
            return Err(format!(
                "duplicate UF2 target_addr 0x{target_addr:08x} in block {idx}"
            ));
        }
    }
    Ok(pages)
}

pub fn validate_uf2(bytes: &[u8]) -> Result<usize, String> {
    parse_uf2_pages(bytes).map(|pages| pages.len())
}

pub fn elf_segments(elf_bytes: &[u8]) -> Result<Vec<(u32, &[u8])>, String> {
    if elf_bytes.len() < 52
        || elf_bytes.len() > MAX_ELF_BYTES
        || &elf_bytes[..7] != b"\x7fELF\x01\x01\x01"
    {
        return Err("invalid or oversized ELF32 little-endian firmware image".into());
    }
    let e_type = u16::from_le_bytes(elf_bytes[16..18].try_into().unwrap());
    let e_machine = u16::from_le_bytes(elf_bytes[18..20].try_into().unwrap());
    let e_version = u32::from_le_bytes(elf_bytes[20..24].try_into().unwrap());
    let e_phoff = u32::from_le_bytes(elf_bytes[28..32].try_into().unwrap()) as usize;
    let e_ehsize = u16::from_le_bytes(elf_bytes[40..42].try_into().unwrap());
    let e_phentsize = u16::from_le_bytes(elf_bytes[42..44].try_into().unwrap()) as usize;
    let e_phnum = u16::from_le_bytes(elf_bytes[44..46].try_into().unwrap()) as usize;

    if e_type != 2
        || e_machine != 40
        || e_version != 1
        || e_ehsize != 52
        || e_phentsize != 32
        || e_phnum == 0
        || e_phnum > 128
    {
        return Err("unsupported Arm ELF header".into());
    }
    let ph_end = e_phoff
        .checked_add(e_phentsize * e_phnum)
        .ok_or("ELF program header table overflow")?;
    if ph_end > elf_bytes.len() {
        return Err("truncated ELF program headers".into());
    }

    let mut segments: Vec<(u32, &[u8])> = Vec::new();
    for i in 0..e_phnum {
        let off_hdr = e_phoff + i * 32;
        let p_type = u32::from_le_bytes(elf_bytes[off_hdr..off_hdr + 4].try_into().unwrap());
        if p_type != 1 {
            continue;
        }
        let p_offset =
            u32::from_le_bytes(elf_bytes[off_hdr + 4..off_hdr + 8].try_into().unwrap()) as usize;
        let p_vaddr = u32::from_le_bytes(elf_bytes[off_hdr + 8..off_hdr + 12].try_into().unwrap());
        let p_paddr = u32::from_le_bytes(elf_bytes[off_hdr + 12..off_hdr + 16].try_into().unwrap());
        let p_filesz =
            u32::from_le_bytes(elf_bytes[off_hdr + 16..off_hdr + 20].try_into().unwrap());
        let p_memsz = u32::from_le_bytes(elf_bytes[off_hdr + 20..off_hdr + 24].try_into().unwrap());

        let file_end = p_offset
            .checked_add(p_filesz as usize)
            .ok_or("ELF load segment file offset overflow")?;
        if p_filesz > p_memsz
            || file_end > elf_bytes.len()
            || (p_paddr as u64) + (p_memsz as u64) > 0x1_0000_0000
            || (p_vaddr as u64) + (p_memsz as u64) > 0x1_0000_0000
        {
            return Err("invalid ELF load segment bounds".into());
        }
        if p_filesz == 0 && p_memsz > 0 {
            if p_vaddr < SRAM_START
                || (p_vaddr as u64) + (p_memsz as u64) > SRAM_END as u64
                || p_paddr < SRAM_START
                || (p_paddr as u64) + (p_memsz as u64) > SRAM_END as u64
            {
                return Err("firmware BSS outside RP2350 SRAM".into());
            }
            continue;
        }
        if p_filesz == 0 {
            continue;
        }
        let pa_end = (p_paddr as u64) + (p_filesz as u64);
        if !p_paddr.is_multiple_of(4)
            || !p_filesz.is_multiple_of(4)
            || p_paddr < FIRMWARE_START
            || pa_end > FIRMWARE_END as u64
        {
            return Err("ELF load segment outside firmware partition or unaligned".into());
        }
        if segments.iter().any(|&(other_pa, other_data)| {
            let other_end = (other_pa as u64) + (other_data.len() as u64);
            !(pa_end <= other_pa as u64 || other_end <= p_paddr as u64)
        }) {
            return Err("overlapping ELF load segments".into());
        }
        segments.push((p_paddr, &elf_bytes[p_offset..file_end]));
    }
    if segments.is_empty() {
        return Err("no file-backed ELF load segments".into());
    }
    Ok(segments)
}

struct PicobinItem {
    typ: u8,
    header: u32,
    values: Vec<u32>,
    pos: u32,
}

fn read_mapped_byte(segments: &[(u32, &[u8])], addr: u32) -> Option<u8> {
    for &(start, data) in segments {
        if addr >= start {
            let offset = (addr - start) as usize;
            if offset < data.len() {
                return Some(data[offset]);
            }
        }
    }
    None
}

fn read_mapped_word(segments: &[(u32, &[u8])], addr: u32) -> Result<u32, String> {
    if !addr.is_multiple_of(4) {
        return Err("unaligned PICOBIN metadata word access".into());
    }
    let mut bytes = [0u8; 4];
    for (i, slot) in bytes.iter_mut().enumerate() {
        let a = addr
            .checked_add(i as u32)
            .ok_or("PICOBIN word address overflow")?;
        *slot = read_mapped_byte(segments, a)
            .ok_or_else(|| format!("PICOBIN metadata references unmapped address 0x{a:08x}"))?;
    }
    Ok(u32::from_le_bytes(bytes))
}

pub fn verify_signed_picobin_metadata(segments: &[(u32, &[u8])]) -> Result<(), String> {
    let mut first_marker = None;
    for offset in (0..FLASH_SECTOR_SIZE).step_by(4) {
        let addr = FIRMWARE_START + offset;
        if (0..4).all(|i| read_mapped_byte(segments, addr + i).is_some())
            && read_mapped_word(segments, addr)? == 0xffff_ded3
        {
            first_marker = Some(addr);
            break;
        }
    }
    let start = first_marker.ok_or("no first-sector PICOBIN image definition")?;

    let mut current = start;
    let mut visited = HashSet::new();
    let mut blocks: Vec<Vec<PicobinItem>> = Vec::new();
    let mut ends: Vec<u32> = Vec::new();
    loop {
        if visited.len() >= 16 || !visited.insert(current) {
            return Err("lollipop or oversized PICOBIN metadata loop".into());
        }
        if read_mapped_word(segments, current)? != 0xffff_ded3 {
            return Err("invalid PICOBIN block marker".into());
        }
        let mut pos = current
            .checked_add(4)
            .ok_or("PICOBIN block address overflow")?;
        let mut items = Vec::new();
        let mut terminator = None;
        for _ in 0..96 {
            let header = read_mapped_word(segments, pos)?;
            let typ = (header & 0xff) as u8;
            let size = if typ & 0x80 != 0 {
                (header >> 8) & 0xffff
            } else {
                (header >> 8) & 0xff
            };
            if typ == 0xff {
                let expected_words = (pos - current - 4) / 4;
                let end_marker_addr = pos
                    .checked_add(8)
                    .ok_or("PICOBIN terminator address overflow")?;
                if size != expected_words
                    || read_mapped_word(segments, end_marker_addr)? != 0xab12_3579
                {
                    return Err("invalid PICOBIN metadata terminator".into());
                }
                let delta = read_mapped_word(segments, pos + 4)? as i32;
                let block_end = pos.checked_add(12).ok_or("PICOBIN block end overflow")?;
                terminator = Some((delta, block_end));
                break;
            }
            if size == 0 || (pos as u64) + (size as u64) * 4 > (current as u64) + 0x280 {
                return Err("invalid PICOBIN metadata item size".into());
            }
            let mut values = Vec::with_capacity((size - 1) as usize);
            for i in 1..size {
                values.push(read_mapped_word(segments, pos + 4 * i)?);
            }
            items.push(PicobinItem {
                typ,
                header,
                values,
                pos,
            });
            pos += size * 4;
        }
        let (delta, block_end) = terminator.ok_or("unterminated PICOBIN metadata block")?;
        if items.is_empty() || items[0].typ != 0x42 || items.iter().any(|it| it.typ == 0x0a) {
            return Err("partition table or non-image PICOBIN metadata".into());
        }
        let flags = items[0].header >> 16;
        if (flags & 0x773f) != 0x1021 {
            return Err("unexpected PICOBIN image type".into());
        }
        blocks.push(items);
        ends.push(block_end);

        let next = (current as i64) + (delta as i64);
        current = u32::try_from(next).map_err(|_| "PICOBIN loop link overflow")?;
        if current == start {
            break;
        }
    }

    if blocks[0].len() != 1 || blocks[0][0].typ != 0x42 || blocks[0][0].header != 0x1021_0142 {
        return Err("discovery image definition is not canonical".into());
    }
    if blocks.len() != 2 {
        return Err(
            "signed firmware image must contain discovery and signed metadata blocks".into(),
        );
    }
    let signed_blocks: Vec<&Vec<PicobinItem>> = blocks
        .iter()
        .filter(|items| items.iter().any(|it| it.typ == 9))
        .collect();
    if signed_blocks.len() != 1 {
        return Err("missing or ambiguous signed PICOBIN metadata block".into());
    }
    let signed = signed_blocks[0];
    let has_vector = signed.iter().any(|it| it.typ == 3);
    let has_entry = signed.iter().any(|it| it.typ == 0x44);
    if ((signed[0].header >> 16) & 0x800) == 0 || !has_vector || !has_entry {
        return Err("missing signed PICOBIN entry metadata".into());
    }
    if ((blocks[0][0].header >> 16) & !0x800) != ((signed[0].header >> 16) & !0x800) {
        return Err("discovery and signed PICOBIN image types differ".into());
    }

    let maps: Vec<&PicobinItem> = signed.iter().filter(|it| it.typ == 6).collect();
    if maps.len() != 1 {
        return Err("signed PICOBIN block must contain exactly one load map".into());
    }
    let map = maps[0];
    let count = ((map.header >> 24) & 0x7f) as usize;
    let absolute = (map.header & 0x8000_0000) != 0;
    if count == 0 || map.values.len() != 3 * count {
        return Err("malformed signed PICOBIN load map".into());
    }
    let mut covered: Vec<(u64, u64)> = Vec::new();
    for i in 0..count {
        let mut source = map.values[3 * i];
        let target = map.values[3 * i + 1];
        let mut size = map.values[3 * i + 2];
        if source != 0 {
            if absolute {
                if size < target {
                    return Err("invalid absolute PICOBIN load map".into());
                }
                size -= target;
            } else {
                source = source.wrapping_add(map.pos);
            }
            let end = (source as u64) + (size as u64);
            if size == 0 || source < FIRMWARE_START || end > FIRMWARE_END as u64 {
                return Err("signed PICOBIN load map outside firmware partition".into());
            }
            covered.push((source as u64, end));
        }
    }
    if !covered
        .iter()
        .any(|&(lo, hi)| lo <= start as u64 && ends[0] as u64 <= hi)
    {
        return Err("discovery image definition is not covered by signature load map".into());
    }

    let vectors: Vec<&PicobinItem> = signed.iter().filter(|it| it.typ == 3).collect();
    let entries: Vec<&PicobinItem> = signed.iter().filter(|it| it.typ == 0x44).collect();
    if vectors.len() != 1
        || vectors[0].values.len() != 1
        || entries.len() != 1
        || !matches!(entries[0].values.len(), 2 | 3)
    {
        return Err("invalid PICOBIN vector or entry metadata".into());
    }
    let vector = vectors[0].values[0];
    if !covered
        .iter()
        .any(|&(lo, hi)| lo <= vector as u64 && (vector as u64) + 8 <= hi)
    {
        return Err("vector table is not covered by signature load map".into());
    }
    let vector_pc_addr = vector
        .checked_add(4)
        .ok_or("PICOBIN vector address overflow")?;
    if read_mapped_word(segments, vector)? != entries[0].values[1]
        || read_mapped_word(segments, vector_pc_addr)? != entries[0].values[0]
    {
        return Err("signed PICOBIN entry does not match vector table".into());
    }
    Ok(())
}

pub fn expected_pages(segments: &[(u32, &[u8])]) -> Result<BTreeMap<u32, [u8; 256]>, String> {
    if segments.is_empty() {
        return Err("empty ELF segments".into());
    }
    let mut pages: BTreeMap<u32, [u8; 256]> = BTreeMap::new();
    for &(address, data) in segments {
        for (i, &byte) in data.iter().enumerate() {
            let target = address
                .checked_add(i as u32)
                .ok_or("ELF segment address overflow")?;
            let page = target & !(UF2_PAGE_SIZE - 1);
            let offset = (target & (UF2_PAGE_SIZE - 1)) as usize;
            pages.entry(page).or_insert([0u8; 256])[offset] = byte;
        }
    }
    let last = *pages.keys().next_back().ok_or("no ELF flash pages")?;
    let sectors: BTreeSet<u32> = pages
        .keys()
        .map(|&p| p & !(FLASH_SECTOR_SIZE - 1))
        .collect();
    for sector in sectors {
        if sector < FIRMWARE_START
            || (sector as u64) + (FLASH_SECTOR_SIZE as u64) > FIRMWARE_END as u64
        {
            return Err(format!(
                "UF2 erase sector 0x{sector:08x} outside firmware partition [0x{FIRMWARE_START:08x}, 0x{FIRMWARE_END:08x})"
            ));
        }
        for step in (0..FLASH_SECTOR_SIZE).step_by(UF2_PAGE_SIZE as usize) {
            let page = sector + step;
            if page < last {
                pages.entry(page).or_insert([0u8; 256]);
            }
        }
    }
    Ok(pages)
}

pub fn validate_signed_elf_and_uf2(elf_bytes: &[u8], uf2_bytes: &[u8]) -> Result<usize, String> {
    let uf2_pages = parse_uf2_pages(uf2_bytes)?;
    let segments = elf_segments(elf_bytes)?;
    verify_signed_picobin_metadata(&segments)?;
    let elf_pages = expected_pages(&segments)?;
    if uf2_pages != elf_pages {
        return Err("UF2 pages do not exactly match signed ELF pages".into());
    }
    Ok(uf2_pages.len())
}

fn dev_id(dev: u64) -> String {
    format!("{}:{}", fs_at::major(dev), fs_at::minor(dev))
}

fn is_digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

fn is_dev_id(value: &str) -> bool {
    let Some((major, minor)) = value.split_once(':') else {
        return false;
    };
    major.parse::<u32>().is_ok()
        && minor.parse::<u32>().is_ok()
        && is_digits(major)
        && is_digits(minor)
}

fn is_strict_ancestor(ancestor: &Path, descendant: &Path) -> bool {
    descendant != ancestor && descendant.starts_with(ancestor)
}

pub fn decode_mountinfo_path(raw: &str) -> Result<PathBuf, String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 3 >= bytes.len() {
                return Err("truncated octal escape in mountinfo path".into());
            }
            let (d0, d1, d2) = (bytes[i + 1], bytes[i + 2], bytes[i + 3]);
            if !(b'0'..=b'3').contains(&d0)
                || !(b'0'..=b'7').contains(&d1)
                || !(b'0'..=b'7').contains(&d2)
            {
                return Err("invalid octal escape in mountinfo path".into());
            }
            let val = ((d0 - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0');
            if val == 0 {
                return Err("NUL byte in mountinfo path".into());
            }
            out.push(val);
            i += 4;
        } else {
            if bytes[i] == 0 {
                return Err("NUL byte in mountinfo path".into());
            }
            out.push(bytes[i]);
            i += 1;
        }
    }
    if out.is_empty() {
        return Err("empty mountinfo path".into());
    }
    Ok(PathBuf::from(OsString::from_vec(out)))
}

fn read_ascii_trimmed(path: &Path) -> io::Result<String> {
    let file = File::open(path)?;
    let mut buf = Vec::new();
    file.take(256).read_to_end(&mut buf)?;
    if buf.len() >= 256 || !buf.is_ascii() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid sysfs attribute",
        ));
    }
    let text = String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(text.trim().to_ascii_lowercase())
}

fn selected_bootsel_usb(usb_devices: &Path) -> Result<UsbDevice, String> {
    let entries = match fs::read_dir(usb_devices) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(NO_BOOTSEL_MSG.into()),
        Err(e) => {
            return Err(format!(
                "failed to inspect USB sysfs {}: {e}",
                usb_devices.display()
            ));
        }
    };
    let mut matches = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| {
            format!(
                "failed to read USB sysfs entry in {}: {e}",
                usb_devices.display()
            )
        })?;
        let path = entry.path();
        let vendor = match read_ascii_trimmed(&path.join("idVendor")) {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!(
                    "failed to read USB idVendor in {}: {e}",
                    path.display()
                ));
            }
        };
        let product = match read_ascii_trimmed(&path.join("idProduct")) {
            Ok(p) => p,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!(
                    "failed to read USB idProduct in {}: {e}",
                    path.display()
                ));
            }
        };
        if (vendor.as_str(), product.as_str()) != (RP2350_USB_VENDOR, RP2350_BOOTSEL_PRODUCT) {
            continue;
        }
        let busnum: u16 = read_ascii_trimmed(&path.join("busnum"))
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|&b| b <= 255)
            .ok_or("USB enumeration changed during discovery")?;
        let devnum: u16 = read_ascii_trimmed(&path.join("devnum"))
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|&d| (1..=127).contains(&d))
            .ok_or("USB enumeration changed during discovery")?;
        let canonical = fs::canonicalize(&path)
            .map_err(|_| "USB enumeration changed during discovery".to_owned())?;
        matches.push(UsbDevice {
            path: canonical,
            busnum,
            devnum,
        });
    }
    match matches.len() {
        0 => Err(NO_BOOTSEL_MSG.into()),
        1 => Ok(matches.pop().unwrap()),
        _ => Err("multiple RP2350 BOOTSEL USB devices attached".into()),
    }
}

fn bootsel_volumes(
    usb_device: &Path,
    mountinfo_path: &Path,
    block_devices: &Path,
) -> Result<Vec<PathBuf>, String> {
    let content = fs::read_to_string(mountinfo_path)
        .map_err(|e| format!("failed to read {}: {e}", mountinfo_path.display()))?;
    let mut volumes = Vec::new();
    for line in content.lines() {
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        if fields.len() < 6
            || !fields[5..].contains(&"-")
            || !is_digits(fields[0])
            || !is_dev_id(fields[2])
        {
            continue;
        }
        let block_path = match fs::canonicalize(block_devices.join(fields[2])) {
            Ok(p) => p,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!("failed to resolve block device {}: {e}", fields[2]));
            }
        };
        if is_strict_ancestor(usb_device, &block_path) {
            volumes.push(decode_mountinfo_path(fields[4])?);
        }
    }
    Ok(volumes)
}

fn mount_attached(
    mountinfo_path: &Path,
    mount_id: &str,
    device: &str,
    volume: &Path,
) -> Result<bool, String> {
    let content = fs::read_to_string(mountinfo_path)
        .map_err(|e| format!("failed to read {}: {e}", mountinfo_path.display()))?;
    let mut matches = Vec::new();
    for line in content.lines() {
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        if fields.len() >= 6 && fields[5..].contains(&"-") && fields[0] == mount_id {
            let mountpoint = decode_mountinfo_path(fields[4])?;
            matches.push((fields[2].to_owned(), mountpoint));
        }
    }
    Ok(matches.len() == 1 && matches[0].0 == device && matches[0].1 == volume)
}

fn parse_fdinfo_mnt_id(fdinfo: &str) -> Result<String, String> {
    let mut ids = Vec::new();
    for line in fdinfo.lines() {
        if let Some(rest) = line.strip_prefix("mnt_id:") {
            let id = rest.trim();
            if !is_digits(id) {
                return Err("invalid mount identity in fdinfo".into());
            }
            ids.push(id.to_owned());
        }
    }
    if ids.len() != 1 {
        return Err("mount identity unavailable".into());
    }
    Ok(ids.pop().unwrap())
}

fn has_rp2350_board_id(info: &str) -> bool {
    info.split('\n').any(|line| {
        line.strip_prefix("Board-ID: RP2350")
            .is_some_and(|rest| rest.bytes().all(|b| b == b' ' || b == b'\r'))
    })
}

fn verify_info_uf2(dir: &File) -> Result<(), String> {
    let fd = fs_at::openat(
        dir,
        INFO_UF2_NAME,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("failed to open {INFO_UF2_NAME}: {e}"))?;
    let file = File::from(fd);
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat {INFO_UF2_NAME}: {e}"))?;
    if !meta.is_file() {
        return Err("INFO_UF2.TXT is not a regular file".into());
    }
    let mut bytes = Vec::new();
    file.take((INFO_UF2_MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("failed to read {INFO_UF2_NAME}: {e}"))?;
    if bytes.len() > INFO_UF2_MAX_BYTES || !bytes.is_ascii() {
        return Err("volume is not an RP2350 bootloader".into());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| "volume is not an RP2350 bootloader")?;
    if !has_rp2350_board_id(text) {
        return Err("volume is not an RP2350 bootloader".into());
    }
    Ok(())
}

pub fn find_bootsel_mount() -> Result<BootselMount, String> {
    find_bootsel_mount_with(&MountProbe::system())
}

pub fn find_bootsel_mount_with(probe: &MountProbe) -> Result<BootselMount, String> {
    let usb = selected_bootsel_usb(&probe.usb_devices)?;
    let mut volumes = bootsel_volumes(&usb.path, &probe.mountinfo, &probe.block_devices)?;
    if volumes.is_empty() {
        return Err(NO_BOOTSEL_MSG.into());
    }
    if volumes.len() > 1 {
        return Err("multiple mounted volumes belong to the RP2350 BOOTSEL USB device".into());
    }
    let raw_volume = volumes.pop().unwrap();
    if !raw_volume.is_absolute() {
        return Err("invalid mass-storage mount path".into());
    }
    let lstat = fs::symlink_metadata(&raw_volume)
        .map_err(|e| format!("invalid mass-storage mount {}: {e}", raw_volume.display()))?;
    if lstat.file_type().is_symlink() || !lstat.file_type().is_dir() {
        return Err("invalid mass-storage mount".into());
    }
    let volume = fs::canonicalize(&raw_volume)
        .map_err(|e| format!("invalid mass-storage mount {}: {e}", raw_volume.display()))?;
    let fd = fs_at::openat(CWD, &volume, DIRECTORY_FLAGS, Mode::empty())
        .map_err(|e| format!("failed to open BOOTSEL mount {}: {e}", volume.display()))?;
    let dir = File::from(fd);

    let fdinfo_path = probe.fdinfo.join(dir.as_raw_fd().to_string());
    let fdinfo = fs::read_to_string(&fdinfo_path).map_err(|e| {
        format!(
            "mount identity unavailable ({}): {e}",
            fdinfo_path.display()
        )
    })?;
    let mount_id = parse_fdinfo_mnt_id(&fdinfo)?;

    let meta = dir
        .metadata()
        .map_err(|e| format!("failed to stat BOOTSEL mount {}: {e}", volume.display()))?;
    if !meta.file_type().is_dir() {
        return Err("invalid mass-storage mount".into());
    }
    let device = dev_id(meta.dev());
    if !mount_attached(&probe.mountinfo, &mount_id, &device, &volume)? {
        return Err("path is not a distinct mounted volume".into());
    }
    let block_path = fs::canonicalize(probe.block_devices.join(&device))
        .map_err(|_| "volume block device unavailable".to_owned())?;
    let current_usb = selected_bootsel_usb(&probe.usb_devices)?;
    if current_usb != usb {
        return Err("selected USB device changed".into());
    }
    if !is_strict_ancestor(&usb.path, &block_path) {
        return Err("volume belongs to another USB device".into());
    }

    verify_info_uf2(&dir)?;

    let mount = BootselMount {
        path: volume,
        dir,
        mount_id,
        device,
        probe: probe.clone(),
    };
    mount.verify()?;
    Ok(mount)
}

fn validate_output_name(file_name: &OsStr) -> Result<&OsStr, String> {
    let name = file_name.to_str().ok_or("invalid UF2 filename")?;
    if name.is_empty()
        || !name.ends_with(".uf2")
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(format!("invalid UF2 destination filename: {name}"));
    }
    Ok(file_name)
}

pub fn copy_uf2_to_bootsel(
    mount: &BootselMount,
    file_name: &OsStr,
    bytes: &[u8],
) -> Result<(), String> {
    copy_uf2_with_sync(mount, file_name, bytes, File::sync_all)
}

fn copy_uf2_with_sync(
    mount: &BootselMount,
    file_name: &OsStr,
    bytes: &[u8],
    sync: impl FnOnce(&File) -> io::Result<()>,
) -> Result<(), String> {
    validate_uf2(bytes)?;
    let name = validate_output_name(file_name)?;
    mount.verify()?;
    let vfs = fs_at::fstatvfs(&mount.dir)
        .map_err(|e| format!("failed to inspect BOOTSEL filesystem space: {e}"))?;
    if vfs.f_bavail.saturating_mul(vfs.f_frsize) < bytes.len() as u64 {
        return Err("insufficient mass-storage space".into());
    }
    let fd = fs_at::openat(
        &mount.dir,
        name,
        CREATE_EXCLUSIVE_FLAGS,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| {
        format!(
            "failed to create UF2 destination {} on {}: {e}",
            Path::new(name).display(),
            mount.path.display()
        )
    })?;
    let mut file = File::from(fd);
    file.write_all(bytes).map_err(|e| {
        format!(
            "failed to write UF2 to {}: {e}",
            mount.path.join(name).display()
        )
    })?;
    mount.verify()?;
    sync(&file).map_err(|e| {
        format!(
            "failed to sync UF2 on {}: {e}",
            mount.path.join(name).display()
        )
    })?;
    drop(file);
    mount.verify()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn make_valid_uf2() -> [u8; UF2_BLOCK_SIZE] {
        let mut block = [0u8; UF2_BLOCK_SIZE];
        block[0..4].copy_from_slice(&UF2_MAGIC_START0.to_le_bytes());
        block[4..8].copy_from_slice(&UF2_MAGIC_START1.to_le_bytes());
        block[8..12].copy_from_slice(&UF2_FLAGS_FAMILY_ID_PRESENT.to_le_bytes());
        block[12..16].copy_from_slice(&FIRMWARE_START.to_le_bytes());
        block[16..20].copy_from_slice(&UF2_PAGE_SIZE.to_le_bytes());
        block[20..24].copy_from_slice(&0u32.to_le_bytes());
        block[24..28].copy_from_slice(&1u32.to_le_bytes());
        block[28..32].copy_from_slice(&UF2_FAMILY_RP2350_ARM_S.to_le_bytes());
        block[508..512].copy_from_slice(&UF2_MAGIC_END.to_le_bytes());
        block
    }

    #[test]
    fn copy_uf2_fails_closed_if_mount_detaches_during_sync() {
        let root = std::env::temp_dir().join(format!(
            "p2kes-uf2-unit-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let usb_real = root.join("sys/devices/pci0/usb1/1-2");
        let block_real = usb_real.join("1-2:1.0/block/sda/sda1");
        let usb_bus = root.join("sys/bus/usb/devices");
        let block_dir = root.join("sys/dev/block");
        let volume = root.join("media/RP2350");
        fs::create_dir_all(&block_real).unwrap();
        fs::create_dir_all(&usb_bus).unwrap();
        fs::create_dir_all(&block_dir).unwrap();
        fs::create_dir_all(&volume).unwrap();

        fs::write(usb_real.join("idVendor"), "2e8a\n").unwrap();
        fs::write(usb_real.join("idProduct"), "000f\n").unwrap();
        fs::write(usb_real.join("busnum"), "1\n").unwrap();
        fs::write(usb_real.join("devnum"), "2\n").unwrap();
        std::os::unix::fs::symlink(&usb_real, usb_bus.join("1-2")).unwrap();

        let vol_file = File::open(&volume).unwrap();
        let vol_dev = dev_id(vol_file.metadata().unwrap().dev());
        let fdinfo =
            fs::read_to_string(format!("/proc/self/fdinfo/{}", vol_file.as_raw_fd())).unwrap();
        let mnt_id = parse_fdinfo_mnt_id(&fdinfo).unwrap();
        drop(vol_file);

        std::os::unix::fs::symlink(&block_real, block_dir.join(&vol_dev)).unwrap();
        fs::write(
            volume.join(INFO_UF2_NAME),
            "UF2 Bootloader v1.0\nModel: Raspberry Pi RP2350\nBoard-ID: RP2350\n",
        )
        .unwrap();

        let canonical_vol = fs::canonicalize(&volume).unwrap();
        let mountinfo = root.join("mountinfo");
        fs::write(
            &mountinfo,
            format!(
                "{mnt_id} 1 {vol_dev} / {} rw - vfat /dev/sda1 rw\n",
                canonical_vol.display()
            ),
        )
        .unwrap();

        let probe = MountProbe {
            usb_devices: usb_bus,
            block_devices: block_dir,
            mountinfo: mountinfo.clone(),
            fdinfo: PathBuf::from("/proc/self/fdinfo"),
        };
        let mount = find_bootsel_mount_with(&probe).unwrap();
        let uf2 = make_valid_uf2();
        let err = copy_uf2_with_sync(&mount, OsStr::new("firmware.uf2"), &uf2, |f| {
            f.sync_all()?;
            // Simulate volume unmounting before post-sync verification completes
            fs::write(&mountinfo, "").unwrap();
            Ok(())
        })
        .unwrap_err();
        assert!(
            err.contains("detached or replaced"),
            "unexpected error: {err}"
        );

        fs::remove_dir_all(&root).unwrap();
    }
}
