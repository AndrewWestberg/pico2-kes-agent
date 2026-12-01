//! Bounded `picotool` v2.3.1 subprocess wrapper and RP2350 policy checks.

use rustix::fs::{self as fs_at, CWD, Mode, OFlags};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const EXPECTED_POLICY: &str = "rp2350-signed-msd-v1";
pub const FIRMWARE_REGION_START: u32 = 0x1000_0000;
pub const FIRMWARE_REGION_END: u32 = 0x1010_0000;
pub const STATE_REGION_START: u32 = 0x1010_0000;
pub const STATE_REGION_END: u32 = 0x1030_8000;

const PICOTOOL_CHECKSUMS_JSON: &str = include_str!("../../security/picotool-checksums.json");
const OTP_POLICY_JSON: &str = include_str!("../../security/otp-policy.json");

const MAX_PICOTOOL_BYTES: usize = 64 * 1024 * 1024;
const MAX_OTP_JSON_BYTES: usize = 64 * 1024;
const MAX_PICOTOOL_OUTPUT_BYTES: usize = 65_536;
const ELF_PT_NOTE: u32 = 4;
const ELF_SHT_NOTE: u32 = 7;
const NT_GNU_BUILD_ID: u32 = 3;

const SET_FIELDS: &[&str] = &[
    "CRIT1.SECURE_BOOT_ENABLE",
    "CRIT1.DEBUG_DISABLE",
    "CRIT1.SECURE_DEBUG_DISABLE",
    "BOOT_FLAGS0.DISABLE_BOOTSEL_USB_PICOBOOT_IFC",
    "BOOT_FLAGS0.DISABLE_BOOTSEL_UART_BOOT",
    "BOOT_FLAGS0.DISABLE_SRAM_WINDOW_BOOT",
    "BOOT_FLAGS0.DISABLE_OTP_BOOT",
    "BOOT_FLAGS0.DISABLE_WATCHDOG_SCRATCH",
    "BOOT_FLAGS0.DISABLE_POWER_SCRATCH",
    "BOOT_FLAGS0.DISABLE_AUTO_SWITCH_ARCH",
    "BOOT_FLAGS0.SINGLE_FLASH_BINARY",
];

const CLEAR_FIELDS: &[&str] = &[
    "CRIT1.BOOT_ARCH",
    "BOOT_FLAGS0.DISABLE_BOOTSEL_USB_MSD_IFC",
    "BOOT_FLAGS0.DISABLE_FLASH_BOOT",
    "BOOT_FLAGS0.ENABLE_OTP_BOOT",
    "BOOT_FLAGS0.ROLLBACK_REQUIRED",
    "BOOT_FLAGS0.OVERRIDE_FLASH_PARTITION_SLOT_SIZE",
];

const LOCK_STAGE_REQUIRED_FIELDS: &[&str] = &[
    "CRIT1.DEBUG_DISABLE",
    "CRIT1.SECURE_DEBUG_DISABLE",
    "BOOT_FLAGS0.DISABLE_BOOTSEL_USB_PICOBOOT_IFC",
    "BOOT_FLAGS0.DISABLE_BOOTSEL_UART_BOOT",
    "BOOT_FLAGS0.DISABLE_SRAM_WINDOW_BOOT",
    "BOOT_FLAGS0.DISABLE_OTP_BOOT",
    "BOOT_FLAGS0.DISABLE_WATCHDOG_SCRATCH",
    "BOOT_FLAGS0.DISABLE_POWER_SCRATCH",
    "BOOT_FLAGS0.DISABLE_AUTO_SWITCH_ARCH",
    "BOOT_FLAGS0.SINGLE_FLASH_BINARY",
];

const PUBLIC_RAW_ROWS: &[u16] = &[
    0x0040, 0x0041, 0x0042, 0x0043, 0x0044, 0x0045, 0x0046, 0x0047, 0x0048, 0x0049, 0x004a, 0x004b,
    0x004c, 0x004d, 0x0f82, 0x0f83, 0x0f84, 0x0f85, 0x0ffc, 0x0ffd, 0x0ffe, 0x0fff,
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PicotoolChecksums {
    pub sha256: String,
    pub build_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PageLockPolicy {
    lock_s: u64,
    lock_ns: u64,
    lock_bl: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct OtpPolicy {
    profile: String,
    firmware_region: (u32, u32),
    state_region: (u32, u32),
    fields: BTreeMap<String, u64>,
    page_locks: BTreeMap<String, PageLockPolicy>,
    rma: bool,
    otp_access_keys: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct UsbCandidate {
    canonical_path: PathBuf,
    vendor: String,
    product: String,
    bus: u8,
    address: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BootselBoardInfo {
    bus: u8,
    address: u8,
    chipid: String,
    stepping: String,
    secure_boot: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PublicOtpSnapshot {
    stepping: String,
    secure_boot: bool,
    rows: BTreeMap<u16, u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum StrictJson {
    Null,
    Bool(bool),
    UInt(u64),
    Int(i64),
    Str(String),
    Array(Vec<StrictJson>),
    Object(BTreeMap<String, StrictJson>),
}

impl<'de> Deserialize<'de> for StrictJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictJson;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON value without duplicate object keys or floating-point numbers")
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictJson::Null)
            }

            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(StrictJson::Bool(v))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(StrictJson::UInt(v))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                if let Ok(u) = u64::try_from(v) {
                    Ok(StrictJson::UInt(u))
                } else {
                    Ok(StrictJson::Int(v))
                }
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StrictJson::Str(v.to_owned()))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(StrictJson::Str(v))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(elem) = seq.next_element()? {
                    items.push(elem);
                }
                Ok(StrictJson::Array(items))
            }

            fn visit_map<M: MapAccess<'de>>(self, mut access: M) -> Result<Self::Value, M::Error> {
                let mut map = BTreeMap::new();
                while let Some((key, value)) = access.next_entry::<String, StrictJson>()? {
                    if map.contains_key(&key) {
                        return Err(de::Error::custom(format!("duplicate JSON key: {key}")));
                    }
                    map.insert(key, value);
                }
                Ok(StrictJson::Object(map))
            }
        }

        deserializer.deserialize_any(StrictVisitor)
    }
}

impl StrictJson {
    fn as_object(&self) -> Result<&BTreeMap<String, StrictJson>, String> {
        match self {
            StrictJson::Object(m) => Ok(m),
            _ => Err("expected JSON object".into()),
        }
    }

    fn as_str(&self) -> Result<&str, String> {
        match self {
            StrictJson::Str(s) => Ok(s.as_str()),
            _ => Err("expected JSON string".into()),
        }
    }

    fn as_u64(&self) -> Result<u64, String> {
        match self {
            StrictJson::UInt(v) => Ok(*v),
            _ => Err("expected non-negative JSON integer".into()),
        }
    }

    fn as_bool(&self) -> Result<bool, String> {
        match self {
            StrictJson::Bool(b) => Ok(*b),
            _ => Err("expected JSON boolean".into()),
        }
    }
}

fn parse_strict_json(bytes: &[u8]) -> Result<StrictJson, String> {
    if bytes.is_empty() || bytes.len() > MAX_OTP_JSON_BYTES {
        return Err("JSON payload is empty or exceeds size limit".into());
    }
    let text = std::str::from_utf8(bytes).map_err(|e| format!("invalid UTF-8 in JSON: {e}"))?;
    let mut de = serde_json::Deserializer::from_str(text);
    let val = StrictJson::deserialize(&mut de).map_err(|e| format!("invalid JSON: {e}"))?;
    de.end()
        .map_err(|e| format!("trailing data after JSON value: {e}"))?;
    Ok(val)
}

fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_lower_hex_even(s: &str) -> bool {
    !s.is_empty()
        && s.len().is_multiple_of(2)
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_32(s: &str) -> Result<[u8; 32], String> {
    if !is_lower_hex(s, 64) {
        return Err("expected 64-character lowercase hexadecimal digest".into());
    }
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[idx * 2..idx * 2 + 2], 16)
            .map_err(|_| "invalid hex byte".to_owned())?;
    }
    Ok(out)
}

fn exact_keys(obj: &BTreeMap<String, StrictJson>, expected: &[&str]) -> Result<(), String> {
    let actual: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    let wanted: BTreeSet<&str> = expected.iter().copied().collect();
    if actual != wanted {
        return Err("unknown or missing JSON fields".into());
    }
    Ok(())
}

pub fn expected_picotool_checksums() -> Result<PicotoolChecksums, String> {
    let val = parse_strict_json(PICOTOOL_CHECKSUMS_JSON.as_bytes())?;
    let obj = val.as_object()?;
    exact_keys(
        obj,
        &[
            "schema_version",
            "purpose",
            "project",
            "tool",
            "version",
            "sha256",
            "build_id",
        ],
    )?;
    if obj["schema_version"].as_u64()? != 1
        || obj["purpose"].as_str()? != "pico2-kes-picotool-checksum-v1"
        || obj["project"].as_str()? != "https://github.com/AndrewWestberg/pico2-kes-agent"
        || obj["tool"].as_str()? != "picotool"
        || obj["version"].as_str()? != "2.3.1"
    {
        return Err("invalid picotool checksums manifest metadata".into());
    }
    let sha256 = obj["sha256"].as_str()?.to_owned();
    let build_id = obj["build_id"].as_str()?.to_owned();
    if !is_lower_hex(&sha256, 64) || !is_lower_hex_even(&build_id) {
        return Err("invalid picotool checksum or build_id format".into());
    }
    Ok(PicotoolChecksums { sha256, build_id })
}

fn parse_page_lock_policy(val: &StrictJson) -> Result<PageLockPolicy, String> {
    let obj = val.as_object()?;
    exact_keys(obj, &["lock_s", "lock_ns", "lock_bl"])?;
    let lock_s = obj["lock_s"].as_u64()?;
    let lock_ns = obj["lock_ns"].as_u64()?;
    let lock_bl = obj["lock_bl"].as_u64()?;
    if lock_s != 1 || !matches!(lock_ns, 1 | 3) || !matches!(lock_bl, 1 | 3) {
        return Err("unsafe OTP page lock configuration".into());
    }
    Ok(PageLockPolicy {
        lock_s,
        lock_ns,
        lock_bl,
    })
}

fn load_expected_otp_policy() -> Result<OtpPolicy, String> {
    parse_otp_policy_bytes(OTP_POLICY_JSON.as_bytes())
}

fn parse_otp_policy_bytes(bytes: &[u8]) -> Result<OtpPolicy, String> {
    let val = parse_strict_json(bytes)?;
    let obj = val.as_object()?;
    exact_keys(
        obj,
        &[
            "schema_version",
            "profile",
            "steppings",
            "flash",
            "firmware_region",
            "state_region",
            "fields",
            "page_locks",
            "rma",
            "otp_access_keys",
            "storage_version",
            "usb_protocol_major",
        ],
    )?;
    if obj["schema_version"].as_u64()? != 1 {
        return Err("unsupported OTP policy schema_version".into());
    }
    let profile = obj["profile"].as_str()?.to_owned();
    if profile != EXPECTED_POLICY {
        return Err(format!(
            "OTP policy profile mismatch: expected {EXPECTED_POLICY}, got {profile}"
        ));
    }
    let steppings = obj["steppings"].as_object()?;
    exact_keys(steppings, &["A2", "A4"])?;
    if steppings["A2"].as_str()? != "qualification-required"
        || steppings["A4"].as_str()? != "expected-compatible-unverified"
    {
        return Err("unsupported OTP stepping policy".into());
    }
    let flash = obj["flash"].as_object()?;
    exact_keys(
        flash,
        &["jedec_id", "sfdp_header", "density_bits_minus_one"],
    )?;
    if flash["jedec_id"].as_str()? != "ef4016"
        || flash["sfdp_header"].as_str()? != "534644500a0100ff00080117800000ff"
        || flash["density_bits_minus_one"].as_u64()? != 0x01ff_ffff
    {
        return Err("unsupported OTP flash policy".into());
    }
    let fw_reg = obj["firmware_region"].as_object()?;
    exact_keys(fw_reg, &["start", "end"])?;
    let fw_start = u32::try_from(fw_reg["start"].as_u64()?).map_err(|_| "region overflow")?;
    let fw_end = u32::try_from(fw_reg["end"].as_u64()?).map_err(|_| "region overflow")?;
    if (fw_start, fw_end) != (FIRMWARE_REGION_START, FIRMWARE_REGION_END) {
        return Err("unsafe firmware_region boundary in OTP policy".into());
    }
    let st_reg = obj["state_region"].as_object()?;
    exact_keys(st_reg, &["start", "end"])?;
    let st_start = u32::try_from(st_reg["start"].as_u64()?).map_err(|_| "region overflow")?;
    let st_end = u32::try_from(st_reg["end"].as_u64()?).map_err(|_| "region overflow")?;
    if (st_start, st_end) != (STATE_REGION_START, STATE_REGION_END) {
        return Err("unsafe state_region boundary in OTP policy".into());
    }

    let raw_fields = obj["fields"].as_object()?;
    let mut expected_field_names: Vec<&str> = Vec::new();
    expected_field_names.extend_from_slice(SET_FIELDS);
    expected_field_names.extend_from_slice(CLEAR_FIELDS);
    expected_field_names.push("BOOT_FLAGS1.KEY_VALID");
    expected_field_names.push("BOOT_FLAGS1.KEY_INVALID");
    exact_keys(raw_fields, &expected_field_names)?;

    let mut fields = BTreeMap::new();
    for (k, v) in raw_fields {
        fields.insert(k.clone(), v.as_u64()?);
    }
    if SET_FIELDS.iter().any(|&k| fields.get(k) != Some(&1)) {
        return Err("required OTP protection disabled in policy".into());
    }
    if CLEAR_FIELDS.iter().any(|&k| fields.get(k) != Some(&0)) {
        return Err("recovery or boot policy conflict in OTP policy".into());
    }
    if fields.get("BOOT_FLAGS1.KEY_VALID") != Some(&1)
        || fields.get("BOOT_FLAGS1.KEY_INVALID") != Some(&14)
    {
        return Err("alternate bootkey authority enabled in OTP policy".into());
    }

    let raw_locks = obj["page_locks"].as_object()?;
    exact_keys(raw_locks, &["2", "63"])?;
    let mut page_locks = BTreeMap::new();
    for (page, lock_val) in raw_locks {
        page_locks.insert(page.clone(), parse_page_lock_policy(lock_val)?);
    }

    let rma = obj["rma"].as_bool()?;
    let otp_access_keys = obj["otp_access_keys"].as_bool()?;
    if rma || otp_access_keys {
        return Err("RMA and OTP access keys are forbidden by policy".into());
    }
    if obj["storage_version"].as_u64()? != 2 || obj["usb_protocol_major"].as_u64()? != 1 {
        return Err("incompatible storage or USB protocol version in OTP policy".into());
    }

    Ok(OtpPolicy {
        profile,
        firmware_region: (fw_start, fw_end),
        state_region: (st_start, st_end),
        fields,
        page_locks,
        rma,
        otp_access_keys,
    })
}

fn align_up(value: usize, align: usize) -> Option<usize> {
    let rem = value % align;
    if rem == 0 {
        Some(value)
    } else {
        value.checked_add(align - rem)
    }
}

fn read_u16_elf(bytes: &[u8], offset: usize, little: bool) -> Result<u16, String> {
    let slice = bytes
        .get(offset..offset.checked_add(2).ok_or("ELF offset overflow")?)
        .ok_or("truncated ELF header")?;
    let arr: [u8; 2] = slice.try_into().unwrap();
    Ok(if little {
        u16::from_le_bytes(arr)
    } else {
        u16::from_be_bytes(arr)
    })
}

fn read_u32_elf(bytes: &[u8], offset: usize, little: bool) -> Result<u32, String> {
    let slice = bytes
        .get(offset..offset.checked_add(4).ok_or("ELF offset overflow")?)
        .ok_or("truncated ELF header")?;
    let arr: [u8; 4] = slice.try_into().unwrap();
    Ok(if little {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    })
}

fn read_u64_elf(bytes: &[u8], offset: usize, little: bool) -> Result<u64, String> {
    let slice = bytes
        .get(offset..offset.checked_add(8).ok_or("ELF offset overflow")?)
        .ok_or("truncated ELF header")?;
    let arr: [u8; 8] = slice.try_into().unwrap();
    Ok(if little {
        u64::from_le_bytes(arr)
    } else {
        u64::from_be_bytes(arr)
    })
}

fn scan_elf_note_region(
    elf: &[u8],
    region_offset: usize,
    region_size: usize,
    region_align: usize,
    little: bool,
    found: &mut BTreeMap<usize, String>,
) -> Result<(), String> {
    let end = region_offset
        .checked_add(region_size)
        .ok_or("ELF note region overflow")?;
    let region = elf
        .get(region_offset..end)
        .ok_or("ELF note region out of bounds")?;
    let align = if region_align == 8 { 8 } else { 4 };
    let mut pos = 0usize;
    while pos < region.len() {
        if region.len() - pos < 12 {
            return Err("truncated ELF note header".into());
        }
        let namesz = read_u32_elf(region, pos, little)? as usize;
        let descsz = read_u32_elf(region, pos + 4, little)? as usize;
        let n_type = read_u32_elf(region, pos + 8, little)?;
        let name_start = pos + 12;
        let name_end = name_start
            .checked_add(namesz)
            .ok_or("ELF note name overflow")?;
        let desc_start = align_up(name_end, align).ok_or("ELF note alignment overflow")?;
        let desc_end = desc_start
            .checked_add(descsz)
            .ok_or("ELF note desc overflow")?;
        if name_end > region.len() || desc_end > region.len() {
            return Err("truncated ELF note payload".into());
        }
        if n_type == NT_GNU_BUILD_ID && &region[name_start..name_end] == b"GNU\0" {
            if descsz == 0 || descsz > 64 {
                return Err("invalid ELF GNU build ID length".into());
            }
            let id_hex = hex_lower(&region[desc_start..desc_end]);
            let abs_pos = region_offset + pos;
            if let Some(prev) = found.get(&abs_pos) {
                if prev != &id_hex {
                    return Err("conflicting ELF GNU build ID note".into());
                }
            } else {
                found.insert(abs_pos, id_hex);
            }
        }
        let next = align_up(desc_end, align).ok_or("ELF note step overflow")?;
        if next <= pos {
            return Err("non-advancing ELF note".into());
        }
        pos = next.min(region.len());
    }
    Ok(())
}

pub fn extract_elf_gnu_build_id(bytes: &[u8]) -> Result<String, String> {
    if bytes.len() < 52 || &bytes[0..4] != b"\x7fELF" {
        return Err("binary is not a valid ELF image".into());
    }
    let class = bytes[4];
    let data = bytes[5];
    let version = bytes[6];
    if version != 1 {
        return Err("unsupported ELF version".into());
    }
    let little = match data {
        1 => true,
        2 => false,
        _ => return Err("unsupported ELF endianness".into()),
    };

    let mut found = BTreeMap::new();
    match class {
        1 => {
            let phoff = read_u32_elf(bytes, 28, little)? as usize;
            let shoff = read_u32_elf(bytes, 32, little)? as usize;
            let phentsize = read_u16_elf(bytes, 42, little)? as usize;
            let phnum = read_u16_elf(bytes, 44, little)? as usize;
            let shentsize = read_u16_elf(bytes, 46, little)? as usize;
            let shnum = read_u16_elf(bytes, 48, little)? as usize;

            if phnum > 0 {
                if phentsize < 32 {
                    return Err("invalid ELF32 program header size".into());
                }
                for i in 0..phnum {
                    let off = phoff
                        .checked_add(i.checked_mul(phentsize).ok_or("ELF32 phdr overflow")?)
                        .ok_or("ELF32 phdr overflow")?;
                    if read_u32_elf(bytes, off, little)? == ELF_PT_NOTE {
                        let p_offset = read_u32_elf(bytes, off + 4, little)? as usize;
                        let p_filesz = read_u32_elf(bytes, off + 16, little)? as usize;
                        let p_align = read_u32_elf(bytes, off + 28, little)? as usize;
                        scan_elf_note_region(
                            bytes, p_offset, p_filesz, p_align, little, &mut found,
                        )?;
                    }
                }
            }
            if shnum > 0 {
                if shentsize < 40 {
                    return Err("invalid ELF32 section header size".into());
                }
                for i in 0..shnum {
                    let off = shoff
                        .checked_add(i.checked_mul(shentsize).ok_or("ELF32 shdr overflow")?)
                        .ok_or("ELF32 shdr overflow")?;
                    if read_u32_elf(bytes, off + 4, little)? == ELF_SHT_NOTE {
                        let sh_offset = read_u32_elf(bytes, off + 16, little)? as usize;
                        let sh_size = read_u32_elf(bytes, off + 20, little)? as usize;
                        let sh_align = read_u32_elf(bytes, off + 32, little)? as usize;
                        scan_elf_note_region(
                            bytes, sh_offset, sh_size, sh_align, little, &mut found,
                        )?;
                    }
                }
            }
        }
        2 => {
            if bytes.len() < 64 {
                return Err("truncated ELF64 header".into());
            }
            let phoff = usize::try_from(read_u64_elf(bytes, 32, little)?)
                .map_err(|_| "ELF64 phoff overflow")?;
            let shoff = usize::try_from(read_u64_elf(bytes, 40, little)?)
                .map_err(|_| "ELF64 shoff overflow")?;
            let phentsize = read_u16_elf(bytes, 54, little)? as usize;
            let phnum = read_u16_elf(bytes, 56, little)? as usize;
            let shentsize = read_u16_elf(bytes, 58, little)? as usize;
            let shnum = read_u16_elf(bytes, 60, little)? as usize;

            if phnum > 0 {
                if phentsize < 56 {
                    return Err("invalid ELF64 program header size".into());
                }
                for i in 0..phnum {
                    let off = phoff
                        .checked_add(i.checked_mul(phentsize).ok_or("ELF64 phdr overflow")?)
                        .ok_or("ELF64 phdr overflow")?;
                    if read_u32_elf(bytes, off, little)? == ELF_PT_NOTE {
                        let p_offset = usize::try_from(read_u64_elf(bytes, off + 8, little)?)
                            .map_err(|_| "ELF64 note offset overflow")?;
                        let p_filesz = usize::try_from(read_u64_elf(bytes, off + 32, little)?)
                            .map_err(|_| "ELF64 note size overflow")?;
                        let p_align = usize::try_from(read_u64_elf(bytes, off + 48, little)?)
                            .map_err(|_| "ELF64 note align overflow")?;
                        scan_elf_note_region(
                            bytes, p_offset, p_filesz, p_align, little, &mut found,
                        )?;
                    }
                }
            }
            if shnum > 0 {
                if shentsize < 64 {
                    return Err("invalid ELF64 section header size".into());
                }
                for i in 0..shnum {
                    let off = shoff
                        .checked_add(i.checked_mul(shentsize).ok_or("ELF64 shdr overflow")?)
                        .ok_or("ELF64 shdr overflow")?;
                    if read_u32_elf(bytes, off + 4, little)? == ELF_SHT_NOTE {
                        let sh_offset = usize::try_from(read_u64_elf(bytes, off + 24, little)?)
                            .map_err(|_| "ELF64 section offset overflow")?;
                        let sh_size = usize::try_from(read_u64_elf(bytes, off + 32, little)?)
                            .map_err(|_| "ELF64 section size overflow")?;
                        let sh_align = usize::try_from(read_u64_elf(bytes, off + 48, little)?)
                            .map_err(|_| "ELF64 section align overflow")?;
                        scan_elf_note_region(
                            bytes, sh_offset, sh_size, sh_align, little, &mut found,
                        )?;
                    }
                }
            }
        }
        _ => return Err("unsupported ELF class".into()),
    }

    let distinct: BTreeSet<&str> = found.values().map(String::as_str).collect();
    if distinct.len() != 1 || found.is_empty() {
        return Err(format!(
            "picotool GNU build ID unavailable or ambiguous (found {} notes)",
            found.len()
        ));
    }
    Ok(found.into_values().next().unwrap())
}

fn open_and_verify_picotool(
    picotool_bin: &Path,
    checksums: &PicotoolChecksums,
) -> Result<File, String> {
    let raw = picotool_bin.as_os_str().as_bytes();
    if raw.is_empty() || raw.contains(&0) {
        return Err("invalid picotool path".into());
    }
    let fd = fs_at::openat(
        CWD,
        picotool_bin,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("failed to open picotool {}: {e}", picotool_bin.display()))?;
    let file = File::from(fd);
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat picotool {}: {e}", picotool_bin.display()))?;
    let trusted_owner = meta.uid() == 0 || meta.uid() == rustix::process::geteuid().as_raw();
    if !meta.is_file() || !trusted_owner || (meta.mode() & 0o022 != 0) {
        return Err(format!(
            "picotool {} must be a root- or owner-controlled non-writable regular file",
            picotool_bin.display()
        ));
    }

    let mut bytes = Vec::new();
    (&file)
        .take((MAX_PICOTOOL_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("failed to read picotool {}: {e}", picotool_bin.display()))?;
    if bytes.is_empty() || bytes.len() > MAX_PICOTOOL_BYTES {
        return Err(format!(
            "picotool {} is empty or exceeds size limit",
            picotool_bin.display()
        ));
    }

    let actual_sha256 = hex_lower(&Sha256::digest(&bytes));
    if actual_sha256 != checksums.sha256 {
        return Err(format!(
            "picotool SHA-256 verification failed for {}: expected {}, got {actual_sha256}",
            picotool_bin.display(),
            checksums.sha256
        ));
    }

    let actual_build_id = extract_elf_gnu_build_id(&bytes)?;
    if actual_build_id != checksums.build_id {
        return Err(format!(
            "picotool GNU build ID verification failed for {}: expected {}, got {actual_build_id}",
            picotool_bin.display(),
            checksums.build_id
        ));
    }

    Ok(file)
}

fn sanitize_picotool_env<I>(cmd: &mut Command, inherited_vars: I) -> Vec<OsString>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    let mut removed = Vec::new();
    for (key, _) in inherited_vars {
        if key.as_os_str().as_bytes().starts_with(b"LD_") {
            cmd.env_remove(&key);
            removed.push(key);
        }
    }
    cmd.env("LC_ALL", "C");
    removed
}

pub fn run_picotool_verified(
    picotool_bin: &Path,
    args: &[&str],
    checksums: &PicotoolChecksums,
) -> Result<String, String> {
    if args.iter().any(|a| a.contains('\0')) {
        return Err("NUL byte in picotool argument".into());
    }
    let pinned_bin = open_and_verify_picotool(picotool_bin, checksums)?;
    let fd_path = format!("/proc/self/fd/{}", pinned_bin.as_raw_fd());

    let mut cmd = Command::new(&fd_path);
    cmd.arg0(picotool_bin);
    cmd.args(args);
    cmd.stdin(Stdio::null());
    sanitize_picotool_env(&mut cmd, std::env::vars_os());

    let out = cmd
        .output()
        .map_err(|e| format!("failed to execute {}: {e}", picotool_bin.display()))?;
    drop(pinned_bin);

    if out.stdout.len() > MAX_PICOTOOL_OUTPUT_BYTES || out.stderr.len() > MAX_PICOTOOL_OUTPUT_BYTES
    {
        return Err("picotool output exceeded bounded limit".into());
    }
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("picotool {:?} failed: {stderr}", args));
    }
    String::from_utf8(out.stdout).map_err(|e| format!("non-UTF8 picotool output: {e}"))
}

pub fn run_picotool(picotool_bin: &Path, args: &[&str]) -> Result<String, String> {
    let checksums = expected_picotool_checksums()?;
    run_picotool_verified(picotool_bin, args, &checksums)
}

fn validate_serial(serial: &str) -> Result<(), String> {
    if !is_lower_hex(serial, 16) {
        return Err("invalid --serial value: expected 16 lowercase hexadecimal characters".into());
    }
    Ok(())
}

fn read_sysfs_trimmed(path: &Path) -> io::Result<String> {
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

fn select_single_bootsel_usb(usb_devices: &Path) -> Result<UsbCandidate, String> {
    let entries = match fs::read_dir(usb_devices) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err("no RP2350 BOOTSEL USB device found".into());
        }
        Err(e) => {
            return Err(format!(
                "failed to inspect USB sysfs {}: {e}",
                usb_devices.display()
            ));
        }
    };

    let mut candidates = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| {
            format!(
                "failed to read USB sysfs entry in {}: {e}",
                usb_devices.display()
            )
        })?;
        let path = entry.path();
        let vendor = match read_sysfs_trimmed(&path.join("idVendor")) {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!(
                    "failed to read USB idVendor in {}: {e}",
                    path.display()
                ));
            }
        };
        let product = match read_sysfs_trimmed(&path.join("idProduct")) {
            Ok(p) => p,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!(
                    "failed to read USB idProduct in {}: {e}",
                    path.display()
                ));
            }
        };
        if !matches!(
            (vendor.as_str(), product.as_str()),
            ("2e8a", "000f") | ("2e8a", "0003") | ("1209", "4b45")
        ) {
            continue;
        }
        let bus: u8 = read_sysfs_trimmed(&path.join("busnum"))
            .ok()
            .and_then(|s| s.parse::<u16>().ok())
            .and_then(|b| u8::try_from(b).ok())
            .ok_or("USB enumeration changed during board discovery")?;
        let address: u8 = read_sysfs_trimmed(&path.join("devnum"))
            .ok()
            .and_then(|s| s.parse::<u8>().ok())
            .filter(|&d| (1..=127).contains(&d))
            .ok_or("USB enumeration changed during board discovery")?;
        let canonical_path = fs::canonicalize(&path)
            .map_err(|_| "USB enumeration changed during board discovery".to_owned())?;
        candidates.push(UsbCandidate {
            canonical_path,
            vendor,
            product,
            bus,
            address,
        });
    }

    if candidates.is_empty() {
        return Err("no RP2350 BOOTSEL USB device found".into());
    }
    if candidates.len() > 1 {
        return Err("multiple candidate RP2350/Pico USB devices attached".into());
    }
    let chosen = candidates.pop().unwrap();
    if (chosen.vendor.as_str(), chosen.product.as_str()) == ("2e8a", "0003") {
        return Err("RP2040 devices are not supported".into());
    }
    if (chosen.vendor.as_str(), chosen.product.as_str()) != ("2e8a", "000f") {
        return Err("selected board must be in RP2350 BOOTSEL mode".into());
    }
    Ok(chosen)
}

fn parse_bootsel_info(
    output: &str,
    serial: &str,
    bus: u8,
    address: u8,
) -> Result<BootselBoardInfo, String> {
    if !output.is_ascii() || output.len() > MAX_PICOTOOL_OUTPUT_BYTES || output.contains('\0') {
        return Err("invalid picotool device info output".into());
    }
    const ALLOWED: &[&str] = &[
        "type",
        "revision",
        "package",
        "chipid",
        "flash devinfo",
        "current cpu",
        "available cpus",
        "default cpu",
        "secure boot",
        "debug enable",
        "secure debug enable",
        "boot_random",
        "boot type",
        "last booted partition",
        "explicit buy pending",
        "other slot/partition erased",
        "OTP version applied",
        "diagnostic source",
        "last boot diagnostics",
        "reboot param 0",
        "reboot param 1",
        "rom gitrev",
        "flash size",
    ];
    let mut fields: BTreeMap<&str, &str> = BTreeMap::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed == "Device Information" {
            continue;
        }
        if !line.starts_with([' ', '\t']) {
            return Err("unexpected picotool device info line format".into());
        }
        let Some((raw_key, raw_val)) = line.split_once(':') else {
            return Err("malformed picotool device info entry".into());
        };
        let key = raw_key.trim_matches([' ', '\t']);
        let val = raw_val.trim_matches([' ', '\t']);
        if !ALLOWED.contains(&key) || fields.insert(key, val).is_some() {
            return Err(format!(
                "unexpected or duplicate picotool device field: {key}"
            ));
        }
    }

    let dev_type = fields
        .get("type")
        .copied()
        .ok_or("missing picotool type field")?;
    if !matches!(dev_type, "RP2350" | "RP2350(64k)") {
        return Err(format!("unsupported BOOTSEL device type: {dev_type}"));
    }
    let chipid_raw = fields
        .get("chipid")
        .copied()
        .ok_or("missing picotool chipid field")?;
    let Some(chipid) = chipid_raw.strip_prefix("0x") else {
        return Err("malformed picotool chipid field".into());
    };
    if !is_lower_hex(chipid, 16) || chipid != serial {
        return Err("BOOTSEL CHIPID does not match --serial".into());
    }
    let secure_boot = match fields
        .get("secure boot")
        .copied()
        .ok_or("missing picotool secure boot field")?
    {
        "0" => false,
        "1" => true,
        other => return Err(format!("invalid picotool secure boot value: {other}")),
    };
    let stepping = fields
        .get("revision")
        .copied()
        .ok_or("missing picotool revision field")?;
    if !matches!(stepping, "A2" | "A4") {
        return Err(format!("unsupported silicon stepping: {stepping}"));
    }
    let current_cpu = fields
        .get("current cpu")
        .copied()
        .ok_or("missing picotool current cpu field")?;
    let avail_cpus = fields
        .get("available cpus")
        .copied()
        .ok_or("missing picotool available cpus field")?;
    if current_cpu != "ARM" || !avail_cpus.split(", ").any(|c| c == "ARM") {
        return Err("RP2350 ARM architecture unavailable".into());
    }
    if let Some(&default_cpu) = fields.get("default cpu")
        && default_cpu != "ARM"
    {
        return Err("conflicting RP2350 default CPU architecture".into());
    }

    Ok(BootselBoardInfo {
        bus,
        address,
        chipid: chipid.to_owned(),
        stepping: stepping.to_owned(),
        secure_boot,
    })
}

fn identify_bootsel_board<F>(
    usb_devices: &Path,
    serial: &str,
    exec: &F,
) -> Result<(UsbCandidate, BootselBoardInfo), String>
where
    F: Fn(&[&str]) -> Result<String, String>,
{
    validate_serial(serial)?;
    let usb = select_single_bootsel_usb(usb_devices)?;
    let bus_str = usb.bus.to_string();
    let addr_str = usb.address.to_string();
    let out = exec(&[
        "info",
        "--device",
        "--debug",
        "--bus",
        &bus_str,
        "--address",
        &addr_str,
    ])?;
    let info = parse_bootsel_info(&out, serial, usb.bus, usb.address)?;
    let current_usb = select_single_bootsel_usb(usb_devices)?;
    if current_usb != usb {
        return Err("USB device changed during board identification".into());
    }
    Ok((usb, info))
}

fn parse_public_otp_rows(
    output: &str,
    expected_rows: &[u16],
    ecc_16bit: bool,
) -> Result<BTreeMap<u16, u32>, String> {
    if !output.is_ascii() || output.contains('\0') {
        return Err("invalid picotool OTP output".into());
    }
    let expected_set: BTreeSet<u16> = expected_rows.iter().copied().collect();
    let mut rows = BTreeMap::new();
    let mut current_row: Option<u16> = None;
    let mut current_has_value = true;

    for raw_line in output.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = raw_line.strip_prefix("ROW ") {
            if current_row.is_some() && !current_has_value {
                return Err("OTP row missing VALUE line".into());
            }
            let rest = rest.trim();
            let Some(hex_part) = rest.strip_prefix("0x") else {
                return Err("malformed OTP row header".into());
            };
            if hex_part.len() < 4 || !is_lower_hex(&hex_part[..4], 4) {
                return Err("malformed OTP row index".into());
            }
            let suffix = &hex_part[4..];
            if !suffix.is_empty() && !suffix.starts_with(": OTP_DATA_") {
                return Err("unexpected OTP row header suffix".into());
            }
            let row = u16::from_str_radix(&hex_part[..4], 16)
                .map_err(|_| "invalid OTP row index".to_owned())?;
            if !expected_set.contains(&row) || rows.contains_key(&row) {
                return Err("unexpected or duplicate OTP row in readback".into());
            }
            current_row = Some(row);
            current_has_value = false;
        } else if let Some(val_hex) = trimmed.strip_prefix("VALUE 0x") {
            let Some(row) = current_row else {
                return Err("unexpected OTP VALUE before ROW header".into());
            };
            if current_has_value {
                return Err("duplicate VALUE line for OTP row".into());
            }
            let valid_len = if ecc_16bit {
                is_lower_hex(val_hex, 4)
            } else {
                is_lower_hex(val_hex, 4) || is_lower_hex(val_hex, 6)
            };
            if !valid_len {
                return Err("malformed OTP row VALUE".into());
            }
            let val = u32::from_str_radix(val_hex, 16)
                .map_err(|_| "invalid OTP row hex value".to_owned())?;
            if ecc_16bit && val > 0xffff {
                return Err("ECC OTP row value exceeds 16 bits".into());
            }
            rows.insert(row, val);
            current_has_value = true;
        } else if trimmed.starts_with("field ") {
            if !current_has_value {
                return Err("OTP field annotation appeared before VALUE".into());
            }
        } else {
            return Err("unexpected line in picotool OTP output".into());
        }
    }

    if current_row.is_some() && !current_has_value {
        return Err("truncated OTP row output".into());
    }
    if rows.len() != expected_set.len() {
        return Err("incomplete public OTP snapshot".into());
    }
    Ok(rows)
}

fn read_public_otp_snapshot<F>(
    usb_devices: &Path,
    serial: &str,
    exec: &F,
) -> Result<(UsbCandidate, BootselBoardInfo, PublicOtpSnapshot), String>
where
    F: Fn(&[&str]) -> Result<String, String>,
{
    let (_, first_info) = identify_bootsel_board(usb_devices, serial, exec)?;
    let bus_str = first_info.bus.to_string();
    let addr_str = first_info.address.to_string();

    // Device selection (--bus/--address) must precede row selectors in picotool 2.3.1.
    let raw_row_args: Vec<String> = PUBLIC_RAW_ROWS.iter().map(|r| format!("0x{r:x}")).collect();
    let mut raw_cmd: Vec<&str> = vec![
        "otp",
        "get",
        "-c",
        "1",
        "-r",
        "-n",
        "--bus",
        &bus_str,
        "--address",
        &addr_str,
    ];
    raw_cmd.extend(raw_row_args.iter().map(String::as_str));
    let raw_out = exec(&raw_cmd)?;
    let mut rows = parse_public_otp_rows(&raw_out, PUBLIC_RAW_ROWS, false)?;

    let ecc_rows: Vec<u16> = (0x0080..0x00c0).collect();
    let ecc_row_args: Vec<String> = ecc_rows.iter().map(|r| format!("0x{r:x}")).collect();
    let mut ecc_cmd: Vec<&str> = vec![
        "otp",
        "get",
        "-c",
        "1",
        "-e",
        "-n",
        "--bus",
        &bus_str,
        "--address",
        &addr_str,
    ];
    ecc_cmd.extend(ecc_row_args.iter().map(String::as_str));
    let ecc_out = exec(&ecc_cmd)?;
    let ecc_parsed = parse_public_otp_rows(&ecc_out, &ecc_rows, true)?;
    rows.extend(ecc_parsed);

    let (usb, info) = identify_bootsel_board(usb_devices, serial, exec)?;
    if (info.bus, info.address, info.secure_boot, &info.stepping)
        != (
            first_info.bus,
            first_info.address,
            first_info.secure_boot,
            &first_info.stepping,
        )
    {
        return Err("board identity or state changed during OTP inspection".into());
    }

    let snapshot = PublicOtpSnapshot {
        stepping: info.stepping.clone(),
        secure_boot: info.secure_boot,
        rows,
    };
    Ok((usb, info, snapshot))
}

fn decode_lock_byte(raw: u32) -> Result<u8, String> {
    if raw > 0x00ff_ffff {
        return Err("invalid 24-bit OTP lock word".into());
    }
    let byte = (raw & 0xff) as u8;
    if raw != u32::from(byte) * 0x010101 {
        return Err("incomplete OTP page-lock redundancy".into());
    }
    Ok(byte)
}

fn verify_board_otp_for_stage(
    snapshot: &PublicOtpSnapshot,
    expected_bootkey: &[u8; 32],
    stage: &str,
) -> Result<(), String> {
    for (start, count) in [(0x0040u16, 8u16), (0x0048, 3), (0x004b, 3)] {
        let first = *snapshot
            .rows
            .get(&start)
            .ok_or("missing redundant OTP row")?;
        for offset in 1..count {
            if snapshot.rows.get(&(start + offset)) != Some(&first) {
                return Err("incomplete OTP row redundancy on device".into());
            }
        }
    }
    let critical = snapshot.rows[&0x0040];
    let flags0 = snapshot.rows[&0x0048];
    let flags1 = snapshot.rows[&0x004b];
    if (critical & !0x7 != 0) || ((critical & 1 != 0) != snapshot.secure_boot) {
        return Err("conflicting CRIT1 flags on device".into());
    }
    if flags0 != 0 {
        return Err("BOOT_FLAGS0 restrictions already programmed on device".into());
    }
    if flags1 & !0x0e01 != 0 {
        return Err("unexpected alternate boot authority in BOOT_FLAGS1".into());
    }

    let mut slot_keys = [[0u8; 32]; 4];
    for (slot, key_buf) in slot_keys.iter_mut().enumerate() {
        for word_idx in 0..16usize {
            let row = 0x0080 + (slot as u16) * 16 + (word_idx as u16);
            let word =
                u16::try_from(snapshot.rows[&row]).map_err(|_| "invalid ECC bootkey word")?;
            let le = word.to_le_bytes();
            key_buf[word_idx * 2] = le[0];
            key_buf[word_idx * 2 + 1] = le[1];
        }
    }
    if slot_keys[1..].iter().any(|k| *k != [0u8; 32]) {
        return Err("unexpected alternate boot keys in OTP slots 1..3".into());
    }
    if slot_keys[0] != [0u8; 32] && &slot_keys[0] != expected_bootkey {
        return Err("device OTP BOOTKEY0 does not match AUTHORIZED_BOOTKEY".into());
    }

    for (page, row) in [(1u8, 0x0f82u16), (2, 0x0f84), (62, 0x0ffc), (63, 0x0ffe)] {
        if decode_lock_byte(snapshot.rows[&row])? != 0 {
            return Err(format!("OTP page {page} has access keys or RMA enabled"));
        }
        let perms = decode_lock_byte(snapshot.rows[&(row + 1)])?;
        if perms & 0xc0 != 0 || [0, 2, 4].into_iter().any(|s| ((perms >> s) & 3) == 2) {
            return Err("reserved or conflicting OTP page permissions".into());
        }
        if matches!(page, 1 | 62) {
            if perms & 3 != 0 {
                return Err("OTP flag/permission pages are unexpectedly locked".into());
            }
        } else if stage == "prepare" {
            if perms & 3 != 0 {
                return Err("OTP key pages already locked before prepare".into());
            }
        } else if perms & 3 != 1
            || !matches!((perms >> 2) & 3, 1 | 3)
            || !matches!((perms >> 4) & 3, 1 | 3)
        {
            return Err("prerequisite OTP page locks missing before enable/lock".into());
        }
    }

    match stage {
        "prepare" => {
            if critical != 0 || snapshot.secure_boot {
                return Err("prepare stage requires an unlocked board".into());
            }
        }
        "enable" => {
            if &slot_keys[0] != expected_bootkey || flags1 != 0x0e01 {
                return Err(
                    "enable stage requires prepared AUTHORIZED_BOOTKEY and BOOT_FLAGS1".into(),
                );
            }
            if critical != 0 || snapshot.secure_boot {
                return Err("enable stage requires secure boot not yet enabled".into());
            }
        }
        "lock" => {
            if &slot_keys[0] != expected_bootkey || flags1 != 0x0e01 {
                return Err(
                    "lock stage requires prepared AUTHORIZED_BOOTKEY and BOOT_FLAGS1".into(),
                );
            }
            if critical != 1 || !snapshot.secure_boot {
                return Err("lock stage requires secure boot already enabled".into());
            }
        }
        _ => return Err(format!("unknown otp stage: {stage}")),
    }

    Ok(())
}

fn verify_board_otp_unlocked_for_wipe(snapshot: &PublicOtpSnapshot) -> Result<(), String> {
    if snapshot.secure_boot {
        return Err("wipe refused: secure boot is enabled on this board".into());
    }
    for row in (0x0040u16..0x004e).chain(0x0080u16..0x00c0) {
        if snapshot.rows.get(&row) != Some(&0) {
            return Err("wipe refused: OTP is not in a blank unlocked state".into());
        }
    }
    for &lock_row in &[0x0f84u16, 0x0f85, 0x0ffe, 0x0fff] {
        if snapshot.rows.get(&lock_row) != Some(&0) {
            return Err("wipe refused: OTP authority pages are locked".into());
        }
    }
    Ok(())
}

fn parse_bootkey_json_value(val: &StrictJson) -> Result<[u8; 32], String> {
    match val {
        StrictJson::Str(s) => decode_hex_32(s),
        StrictJson::Array(items) => {
            if items.len() != 32 {
                return Err("OTP bootkey0 array must contain exactly 32 byte values".into());
            }
            let mut key = [0u8; 32];
            for (idx, item) in items.iter().enumerate() {
                let byte = u8::try_from(item.as_u64()?)
                    .map_err(|_| "OTP bootkey0 byte out of 0..=255 range".to_owned())?;
                key[idx] = byte;
            }
            Ok(key)
        }
        _ => Err("OTP bootkey0 must be a 32-byte array or 64-hex string".into()),
    }
}

fn insert_unique_field(
    fields: &mut BTreeMap<String, u64>,
    key: String,
    value: u64,
) -> Result<(), String> {
    if fields.insert(key.clone(), value).is_some() {
        return Err(format!("duplicate OTP field specification: {key}"));
    }
    Ok(())
}

fn validate_page_lock_reg_json(val: &StrictJson) -> Result<(), String> {
    match val {
        StrictJson::UInt(raw) => {
            if raw > &0x3f {
                return Err("reserved bits set in PAGE*_LOCK1".into());
            }
            let lock_s = raw & 3;
            let lock_ns = (raw >> 2) & 3;
            let lock_bl = (raw >> 4) & 3;
            if lock_s != 1 || !matches!(lock_ns, 1 | 3) || !matches!(lock_bl, 1 | 3) {
                return Err("unsafe PAGE*_LOCK1 permissions".into());
            }
            Ok(())
        }
        StrictJson::Object(_) => {
            parse_page_lock_policy(val)?;
            Ok(())
        }
        _ => Err("invalid PAGE*_LOCK1 value".into()),
    }
}

fn validate_otp_stage_json(
    stage: &str,
    json_bytes: &[u8],
    policy: &OtpPolicy,
    authorized_bootkey: &[u8; 32],
) -> Result<(), String> {
    let root = parse_strict_json(json_bytes)?;
    let obj = root.as_object()?;
    if obj.is_empty() {
        return Err("OTP JSON object must not be empty".into());
    }

    let mut normalized_fields: BTreeMap<String, u64> = BTreeMap::new();
    let mut bootkey0: Option<[u8; 32]> = None;
    let mut has_page_locks = false;
    let mut page_lock_regs_seen = BTreeSet::new();

    for (key, val) in obj {
        match key.as_str() {
            "schema_version" => {
                if val.as_u64()? != 1 {
                    return Err("unsupported OTP JSON schema_version".into());
                }
            }
            "profile" => {
                let prof = val.as_str()?;
                if prof != EXPECTED_POLICY || prof != policy.profile {
                    return Err(format!(
                        "OTP JSON profile mismatch: expected {EXPECTED_POLICY}, got {prof}"
                    ));
                }
            }
            "rma" => {
                if val.as_bool()? != policy.rma {
                    return Err("OTP JSON enables forbidden RMA setting".into());
                }
            }
            "otp_access_keys" => {
                if val.as_bool()? != policy.otp_access_keys {
                    return Err("OTP JSON enables forbidden otp_access_keys setting".into());
                }
            }
            "bootkey0" => {
                let parsed = parse_bootkey_json_value(val)?;
                if &parsed != authorized_bootkey {
                    return Err("OTP bootkey0 does not match AUTHORIZED_BOOTKEY".into());
                }
                if bootkey0.replace(parsed).is_some() {
                    return Err("duplicate bootkey0 specification".into());
                }
            }
            "bootkey_sha256" => {
                let parsed = decode_hex_32(val.as_str()?)?;
                if &parsed != authorized_bootkey {
                    return Err("OTP bootkey_sha256 does not match AUTHORIZED_BOOTKEY".into());
                }
            }
            "bootkey1" | "bootkey2" | "bootkey3" => {
                return Err(format!("alternate OTP bootkey slot {key} is forbidden"));
            }
            "fields" => {
                let map = val.as_object()?;
                for (fk, fv) in map {
                    insert_unique_field(&mut normalized_fields, fk.clone(), fv.as_u64()?)?;
                }
            }
            "CRIT1" | "BOOT_FLAGS0" | "BOOT_FLAGS1" => {
                let reg_map = val.as_object()?;
                if reg_map.is_empty() {
                    return Err(format!("empty OTP register object: {key}"));
                }
                for (subk, subv) in reg_map {
                    insert_unique_field(
                        &mut normalized_fields,
                        format!("{key}.{subk}"),
                        subv.as_u64()?,
                    )?;
                }
            }
            "page_locks" => {
                let map = val.as_object()?;
                if stage == "prepare" {
                    exact_keys(map, &["2", "63"])?;
                    for lv in map.values() {
                        parse_page_lock_policy(lv)?;
                    }
                    has_page_locks = true;
                } else if !map.is_empty() {
                    return Err(format!("page_locks are not permitted in otp stage {stage}"));
                }
            }
            "PAGE2_LOCK0" | "PAGE63_LOCK0" => {
                if stage != "prepare" || val.as_u64()? != 0 {
                    return Err(format!("invalid or forbidden {key} in OTP JSON"));
                }
            }
            "PAGE2_LOCK1" | "PAGE63_LOCK1" => {
                if stage != "prepare" {
                    return Err(format!("{key} is only permitted in prepare stage"));
                }
                validate_page_lock_reg_json(val)?;
                page_lock_regs_seen.insert(key.as_str());
            }
            dotted if dotted.contains('.') => {
                insert_unique_field(&mut normalized_fields, dotted.to_owned(), val.as_u64()?)?;
            }
            other => {
                return Err(format!("unrecognized or disallowed OTP JSON key: {other}"));
            }
        }
    }

    if !page_lock_regs_seen.is_empty() && (has_page_locks || page_lock_regs_seen.len() != 2) {
        return Err("incomplete or duplicate OTP page lock register specification".into());
    }

    for (field_name, field_val) in &normalized_fields {
        let Some(&expected_val) = policy.fields.get(field_name) else {
            return Err(format!("OTP field not permitted by policy: {field_name}"));
        };
        if *field_val != expected_val {
            return Err(format!(
                "OTP field {field_name} value {field_val} violates policy {EXPECTED_POLICY} (expected {expected_val})"
            ));
        }
    }

    match stage {
        "prepare" => {
            if bootkey0.is_none() {
                return Err(
                    "prepare stage OTP JSON must define bootkey0 matching AUTHORIZED_BOOTKEY"
                        .into(),
                );
            }
            if normalized_fields.get("BOOT_FLAGS1.KEY_VALID") != Some(&1)
                || normalized_fields.get("BOOT_FLAGS1.KEY_INVALID") != Some(&14)
            {
                return Err(
                    "prepare stage OTP JSON must set BOOT_FLAGS1.KEY_VALID=1 and BOOT_FLAGS1.KEY_INVALID=14"
                        .into(),
                );
            }
            for field_name in normalized_fields.keys() {
                if !field_name.starts_with("BOOT_FLAGS1.") {
                    return Err(format!(
                        "OTP field {field_name} is not permitted during prepare stage"
                    ));
                }
            }
        }
        "enable" => {
            if bootkey0.is_some() {
                return Err("enable stage OTP JSON must not rewrite bootkey0".into());
            }
            if normalized_fields.get("CRIT1.SECURE_BOOT_ENABLE") != Some(&1) {
                return Err("enable stage OTP JSON must set CRIT1.SECURE_BOOT_ENABLE=1".into());
            }
            for field_name in normalized_fields.keys() {
                if !matches!(
                    field_name.as_str(),
                    "CRIT1.SECURE_BOOT_ENABLE" | "CRIT1.BOOT_ARCH"
                ) {
                    return Err(format!(
                        "OTP field {field_name} is not permitted during enable stage"
                    ));
                }
            }
        }
        "lock" => {
            if bootkey0.is_some() {
                return Err("lock stage OTP JSON must not rewrite bootkey0".into());
            }
            for &req in LOCK_STAGE_REQUIRED_FIELDS {
                if normalized_fields.get(req) != Some(&1) {
                    return Err(format!(
                        "lock stage OTP JSON missing required field {req}=1"
                    ));
                }
            }
            for field_name in normalized_fields.keys() {
                if field_name.starts_with("BOOT_FLAGS1.") {
                    return Err(format!(
                        "OTP field {field_name} is not permitted during lock stage"
                    ));
                }
            }
        }
        other => {
            return Err(format!(
                "unknown otp stage: {other} (expected prepare|enable|lock)"
            ));
        }
    }

    Ok(())
}

fn validate_otp_json_path(json_path: &Path) -> Result<&str, String> {
    let path_str = json_path.to_str().ok_or("non-UTF8 OTP path")?;
    if path_str.is_empty() {
        return Err("OTP JSON path must not be empty".into());
    }
    if path_str.contains('\0') {
        return Err("OTP JSON path must not contain NUL bytes".into());
    }
    if path_str.starts_with('-') {
        return Err("OTP JSON path must not start with '-'".into());
    }
    Ok(path_str)
}

struct PinnedOwnerFile {
    _file: File,
    dev_ino: (u64, u64),
    bytes: Vec<u8>,
}

fn read_pinned_owner_file(path: &Path) -> Result<PinnedOwnerFile, String> {
    let file = crate::files::open_owner_controlled_file(path)
        .map_err(|e| format!("unsafe OTP JSON file {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat OTP JSON {}: {e}", path.display()))?;
    let mut bytes = Vec::new();
    (&file)
        .take((MAX_OTP_JSON_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("failed to read OTP JSON {}: {e}", path.display()))?;
    if bytes.is_empty() || bytes.len() > MAX_OTP_JSON_BYTES {
        return Err("OTP JSON file is empty or exceeds size limit".into());
    }
    Ok(PinnedOwnerFile {
        _file: file,
        dev_ino: (meta.dev(), meta.ino()),
        bytes,
    })
}

fn verify_same_inode(path: &Path, expected_dev_ino: (u64, u64)) -> Result<(), String> {
    let current = fs::symlink_metadata(path)
        .map_err(|_| "OTP JSON path disappeared or changed during execution".to_owned())?;
    if !current.file_type().is_file() || (current.dev(), current.ino()) != expected_dev_ino {
        return Err("OTP JSON file was replaced during execution".into());
    }
    Ok(())
}

fn confirm_wipe_interactive<R: BufRead, W: Write>(
    serial: &str,
    stdin_is_tty: bool,
    stdout_is_tty: bool,
    reader: &mut R,
    writer: &mut W,
) -> Result<(), String> {
    if !stdin_is_tty || !stdout_is_tty {
        return Err("wipe requires --yes or interactive TTY confirmation".into());
    }
    write!(
        writer,
        "Permanent state erasure removes all stored keys and pools on RP2350 serial {serial}.\n\
         Erase state region (0x{STATE_REGION_START:08x}..0x{STATE_REGION_END:08x}) now? [y/N] "
    )
    .and_then(|()| writer.flush())
    .map_err(|e| format!("failed to write confirmation prompt: {e}"))?;

    let mut line = String::new();
    reader
        .take(32)
        .read_line(&mut line)
        .map_err(|e| format!("failed to read confirmation input: {e}"))?;
    if !line.ends_with('\n') {
        return Err("wipe confirmation not granted".into());
    }
    let answer = line.trim();
    if answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes") {
        Ok(())
    } else {
        Err("wipe confirmation not granted".into())
    }
}

fn otp_stage_with<F>(
    serial: &str,
    stage: &str,
    json_path: &Path,
    authorized_bootkey: Option<[u8; 32]>,
    usb_devices: &Path,
    exec: F,
) -> Result<(), String>
where
    F: Fn(&[&str]) -> Result<String, String>,
{
    if !matches!(stage, "prepare" | "enable" | "lock") {
        return Err(format!(
            "unknown otp stage: {stage} (expected prepare|enable|lock)"
        ));
    }
    let path_str = validate_otp_json_path(json_path)?;
    validate_serial(serial)?;
    let bootkey = authorized_bootkey
        .ok_or("compiled firmware boot authority (AUTHORIZED_BOOTKEY) unavailable")?;
    let policy = load_expected_otp_policy()?;

    let pinned = read_pinned_owner_file(json_path)?;
    validate_otp_stage_json(stage, &pinned.bytes, &policy, &bootkey)?;

    let (usb, info, snapshot) = read_public_otp_snapshot(usb_devices, serial, &exec)?;
    verify_board_otp_for_stage(&snapshot, &bootkey, stage)?;

    let (usb_now, info_now) = identify_bootsel_board(usb_devices, serial, &exec)?;
    if usb_now != usb || info_now != info {
        return Err("selected RP2350 board changed before OTP load".into());
    }
    verify_same_inode(json_path, pinned.dev_ino)?;

    let bus_str = info.bus.to_string();
    let addr_str = info.address.to_string();
    exec(&[
        "otp",
        "load",
        "--bus",
        &bus_str,
        "--address",
        &addr_str,
        "--",
        path_str,
    ])?;
    verify_same_inode(json_path, pinned.dev_ino)?;
    drop(pinned);
    Ok(())
}

fn wipe_device_with<F, C>(
    serial: &str,
    yes: bool,
    confirm: C,
    usb_devices: &Path,
    exec: F,
) -> Result<(), String>
where
    F: Fn(&[&str]) -> Result<String, String>,
    C: FnOnce(&str) -> Result<(), String>,
{
    validate_serial(serial)?;
    let policy = load_expected_otp_policy()?;
    if !yes {
        confirm(serial)?;
    }

    let (usb, info, snapshot) = read_public_otp_snapshot(usb_devices, serial, &exec)?;
    verify_board_otp_unlocked_for_wipe(&snapshot)?;

    let (usb_now, info_now) = identify_bootsel_board(usb_devices, serial, &exec)?;
    if usb_now != usb || info_now != info || info_now.secure_boot {
        return Err("selected RP2350 board changed before state wipe".into());
    }

    let start_hex = format!("0x{:08x}", policy.state_region.0);
    let end_hex = format!("0x{:08x}", policy.state_region.1);
    let bus_str = info.bus.to_string();
    let addr_str = info.address.to_string();
    exec(&[
        "erase",
        "-r",
        &start_hex,
        &end_hex,
        "--bus",
        &bus_str,
        "--address",
        &addr_str,
    ])
    .map(|_| ())
}

pub fn wipe_device(picotool_bin: &Path, serial: &str, yes: bool) -> Result<(), String> {
    let checksums = expected_picotool_checksums()?;
    wipe_device_with(
        serial,
        yes,
        |s| {
            let stdin = io::stdin();
            let stdout = io::stdout();
            let stdin_tty = rustix::termios::isatty(&stdin);
            let stdout_tty = rustix::termios::isatty(&stdout);
            let mut reader = BufReader::new(stdin.lock());
            let mut writer = stdout.lock();
            confirm_wipe_interactive(s, stdin_tty, stdout_tty, &mut reader, &mut writer)
        },
        Path::new("/sys/bus/usb/devices"),
        |args| {
            let _ = open_and_verify_picotool(picotool_bin, &checksums)?;
            run_picotool_verified(picotool_bin, args, &checksums)
        },
    )
}

pub fn otp_stage(
    picotool_bin: &Path,
    serial: &str,
    stage: &str,
    json_path: &Path,
) -> Result<(), String> {
    otp_stage_with(
        serial,
        stage,
        json_path,
        kes_protocol::security::AUTHORIZED_BOOTKEY,
        Path::new("/sys/bus/usb/devices"),
        |args| run_picotool(picotool_bin, args),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::RefCell;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);
    const TEST_SERIAL: &str = "0123456789abcdef";

    struct OwnerTempDir(PathBuf);

    impl OwnerTempDir {
        fn new(label: &str) -> Self {
            loop {
                let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir().join(format!(
                    "p2kes-picotool-{label}-{}-{seq}",
                    std::process::id()
                ));
                match fs::create_dir(&path) {
                    Ok(()) => {
                        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
                        return Self(path);
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("failed to create test dir: {e}"),
                }
            }
        }

        fn write_owner_json(&self, name: &str, bytes: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            crate::files::publish_no_clobber(&path, bytes, 0o600).unwrap();
            path
        }

        fn create_usb_sysfs(&self, devices: &[(&str, &str, &str, u8, u8)]) -> PathBuf {
            let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let sys_real = self.0.join(format!("sys_real_{seq}"));
            let usb_bus = self.0.join(format!("usb_devices_{seq}"));
            fs::create_dir_all(&sys_real).unwrap();
            fs::create_dir_all(&usb_bus).unwrap();
            for &(slot, vendor, product, bus, devnum) in devices {
                let real = sys_real.join(slot);
                fs::create_dir_all(&real).unwrap();
                fs::write(real.join("idVendor"), format!("{vendor}\n")).unwrap();
                fs::write(real.join("idProduct"), format!("{product}\n")).unwrap();
                fs::write(real.join("busnum"), format!("{bus}\n")).unwrap();
                fs::write(real.join("devnum"), format!("{devnum}\n")).unwrap();
                symlink(&real, usb_bus.join(slot)).unwrap();
            }
            usb_bus
        }
    }

    impl Drop for OwnerTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn device_info_output(serial: &str, secure_boot: bool, stepping: &str) -> String {
        let sb = u8::from(secure_boot);
        format!(
            "Device Information\n \
               type:                 RP2350\n \
               revision:             {stepping}\n \
               package:              QFN60\n \
               chipid:               0x{serial}\n \
               current cpu:          ARM\n \
               available cpus:       ARM, RISC-V\n \
               default cpu:          ARM\n \
               secure boot:          {sb}\n"
        )
    }

    fn render_raw_rows(overrides: &[(u16, u32)]) -> String {
        let map: BTreeMap<u16, u32> = overrides.iter().copied().collect();
        let mut out = String::new();
        for &row in PUBLIC_RAW_ROWS {
            let val = map.get(&row).copied().unwrap_or(0);
            out.push_str(&format!(
                "ROW 0x{row:04x}: OTP_DATA_RAW\nVALUE 0x{val:06x}\n"
            ));
        }
        out
    }

    fn render_ecc_rows(bootkey0: Option<&[u8; 32]>) -> String {
        let mut out = String::new();
        for row in 0x0080u16..0x00c0 {
            let val = if let (Some(key), true) = (bootkey0, row < 0x0090) {
                let idx = (row - 0x0080) as usize;
                u16::from_le_bytes([key[idx * 2], key[idx * 2 + 1]])
            } else {
                0
            };
            out.push_str(&format!("ROW 0x{row:04x}\nVALUE 0x{val:04x}\n"));
        }
        out
    }

    fn valid_prepare_json(bootkey: &[u8; 32]) -> Vec<u8> {
        serde_json::to_vec_pretty(&json!({
            "profile": EXPECTED_POLICY,
            "bootkey0": bootkey.as_slice(),
            "BOOT_FLAGS1": {
                "KEY_VALID": 1,
                "KEY_INVALID": 14
            },
            "page_locks": {
                "2": { "lock_s": 1, "lock_ns": 1, "lock_bl": 1 },
                "63": { "lock_s": 1, "lock_ns": 1, "lock_bl": 1 }
            }
        }))
        .unwrap()
    }

    fn valid_lock_json() -> Vec<u8> {
        serde_json::to_vec_pretty(&json!({
            "profile": EXPECTED_POLICY,
            "CRIT1": {
                "SECURE_BOOT_ENABLE": 1,
                "DEBUG_DISABLE": 1,
                "SECURE_DEBUG_DISABLE": 1
            },
            "BOOT_FLAGS0": {
                "DISABLE_BOOTSEL_USB_PICOBOOT_IFC": 1,
                "DISABLE_BOOTSEL_UART_BOOT": 1,
                "DISABLE_SRAM_WINDOW_BOOT": 1,
                "DISABLE_OTP_BOOT": 1,
                "DISABLE_WATCHDOG_SCRATCH": 1,
                "DISABLE_POWER_SCRATCH": 1,
                "DISABLE_AUTO_SWITCH_ARCH": 1,
                "SINGLE_FLASH_BINARY": 1
            }
        }))
        .unwrap()
    }

    #[test]
    fn default_picotool_resolves_staged_tools_path() {
        assert_eq!(
            crate::flash::default_picotool(),
            PathBuf::from("/usr/local/share/pico2-kes-agent/tools/picotool")
        );
    }

    #[test]
    fn committed_checksums_and_otp_policy_validate() {
        let checksums = expected_picotool_checksums().unwrap();
        assert_eq!(checksums.sha256.len(), 64);
        assert_eq!(checksums.build_id.len(), 40);

        let policy = load_expected_otp_policy().unwrap();
        assert_eq!(policy.profile, EXPECTED_POLICY);
        assert_eq!(policy.state_region, (STATE_REGION_START, STATE_REGION_END));
        assert!(!policy.rma && !policy.otp_access_keys);
    }

    #[test]
    fn run_picotool_verifies_sha256_and_build_id_and_strips_ld_vars() {
        let dir = OwnerTempDir::new("elf-verify");
        let copied_env = dir.0.join("env");
        let env_bytes = fs::read("/usr/bin/env").unwrap();
        crate::files::publish_no_clobber(&copied_env, &env_bytes, 0o755).unwrap();

        // Production checksums reject /usr/bin/env before execution.
        let prod_err = run_picotool(&copied_env, &[]).unwrap_err();
        assert!(
            prod_err.contains("SHA-256 verification failed"),
            "unexpected error: {prod_err}"
        );

        let actual_sha = hex_lower(&Sha256::digest(&env_bytes));
        let actual_bid = extract_elf_gnu_build_id(&env_bytes).unwrap();

        // Matching SHA-256 with wrong build_id still fails closed.
        let wrong_bid = PicotoolChecksums {
            sha256: actual_sha.clone(),
            build_id: "00".repeat(20),
        };
        let bid_err = run_picotool_verified(&copied_env, &[], &wrong_bid).unwrap_err();
        assert!(
            bid_err.contains("GNU build ID verification failed"),
            "unexpected error: {bid_err}"
        );

        // Symlink and world-writable binary must be rejected even with matching digests.
        let matching = PicotoolChecksums {
            sha256: actual_sha,
            build_id: actual_bid,
        };
        let link = dir.0.join("picotool-link");
        symlink(&copied_env, &link).unwrap();
        assert!(run_picotool_verified(&link, &[], &matching).is_err());

        let writable = dir.0.join("picotool-writable");
        fs::write(&writable, &env_bytes).unwrap();
        fs::set_permissions(&writable, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(run_picotool_verified(&writable, &[], &matching).is_err());

        // Unit check that sanitize_picotool_env removes all LD_* keys.
        let mut dummy = Command::new("/usr/bin/true");
        let removed = sanitize_picotool_env(
            &mut dummy,
            vec![
                (OsString::from("LD_PRELOAD"), OsString::from("/tmp/evil.so")),
                (OsString::from("LD_LIBRARY_PATH"), OsString::from("/tmp")),
                (OsString::from("LD_AUDIT"), OsString::from("/tmp/audit.so")),
                (OsString::from("PATH"), OsString::from("/usr/bin")),
            ],
        );
        assert_eq!(removed.len(), 3);

        // End-to-end execution of verified ELF via /proc/self/fd/<fd> reports clean env.
        let output = run_picotool_verified(&copied_env, &[], &matching).unwrap();
        assert!(output.lines().any(|l| l == "LC_ALL=C"));
        assert!(
            !output.lines().any(|l| l.starts_with("LD_")),
            "unexpected LD_* variable leaked into picotool child: {output}"
        );
    }

    #[test]
    fn otp_stage_rejects_unverified_otp_files_and_none_bootkey() {
        let dir = OwnerTempDir::new("unverified-otp");
        let usb = dir.create_usb_fs_single();
        let bootkey = kes_protocol::security::AUTHORIZED_BOOTKEY.expect("bootkey present");
        let calls: RefCell<Vec<Vec<String>>> = RefCell::new(Vec::new());
        let no_calls = |args: &[&str]| -> Result<String, String> {
            calls
                .borrow_mut()
                .push(args.iter().map(|s| (*s).to_owned()).collect());
            Err("picotool should not have been invoked".into())
        };

        // 1. Empty OTP JSON object
        let empty = dir.write_owner_json("empty.json", b"{}");
        assert!(
            otp_stage_with(
                TEST_SERIAL,
                "prepare",
                &empty,
                Some(bootkey),
                &usb,
                no_calls
            )
            .is_err()
        );

        // 2. Unauthorized bootkey0 (unverified signing key)
        let mut wrong_key = bootkey;
        wrong_key[0] ^= 0xff;
        let wrong_otp = dir.write_owner_json("wrong-key.json", &valid_prepare_json(&wrong_key));
        let err = otp_stage_with(
            TEST_SERIAL,
            "prepare",
            &wrong_otp,
            Some(bootkey),
            &usb,
            no_calls,
        )
        .unwrap_err();
        assert!(
            err.contains("AUTHORIZED_BOOTKEY"),
            "unexpected error: {err}"
        );

        // 3. Duplicate JSON key smuggling attempt
        let dup_json = format!(
            r#"{{"bootkey0":"{}","bootkey0":"{}","BOOT_FLAGS1":{{"KEY_VALID":1,"KEY_INVALID":14}}}}"#,
            "00".repeat(32),
            hex_lower(&bootkey)
        );
        let dup_otp = dir.write_owner_json("dup.json", dup_json.as_bytes());
        let err = otp_stage_with(
            TEST_SERIAL,
            "prepare",
            &dup_otp,
            Some(bootkey),
            &usb,
            no_calls,
        )
        .unwrap_err();
        assert!(
            err.contains("duplicate JSON key"),
            "unexpected error: {err}"
        );

        // 4. Policy profile mismatch or weakening security fields
        let bad_profile = dir.write_owner_json(
            "bad-profile.json",
            serde_json::to_vec(&json!({
                "profile": "unlocked",
                "bootkey0": bootkey.as_slice(),
                "BOOT_FLAGS1": { "KEY_VALID": 1, "KEY_INVALID": 14 }
            }))
            .unwrap()
            .as_slice(),
        );
        assert!(
            otp_stage_with(
                TEST_SERIAL,
                "prepare",
                &bad_profile,
                Some(bootkey),
                &usb,
                no_calls
            )
            .is_err()
        );

        let disable_msd = dir.write_owner_json(
            "disable-msd.json",
            serde_json::to_vec(&json!({
                "CRIT1": { "DEBUG_DISABLE": 1, "SECURE_DEBUG_DISABLE": 1 },
                "BOOT_FLAGS0": {
                    "DISABLE_BOOTSEL_USB_PICOBOOT_IFC": 1,
                    "DISABLE_BOOTSEL_UART_BOOT": 1,
                    "DISABLE_SRAM_WINDOW_BOOT": 1,
                    "DISABLE_OTP_BOOT": 1,
                    "DISABLE_WATCHDOG_SCRATCH": 1,
                    "DISABLE_POWER_SCRATCH": 1,
                    "DISABLE_AUTO_SWITCH_ARCH": 1,
                    "SINGLE_FLASH_BINARY": 1,
                    "DISABLE_BOOTSEL_USB_MSD_IFC": 1
                }
            }))
            .unwrap()
            .as_slice(),
        );
        assert!(
            otp_stage_with(
                TEST_SERIAL,
                "lock",
                &disable_msd,
                Some(bootkey),
                &usb,
                no_calls
            )
            .is_err()
        );

        // 5. Non-owner-controlled (world-writable or symlinked) OTP file
        let valid_prep = dir.write_owner_json("valid-prepare.json", &valid_prepare_json(&bootkey));
        let symlink_otp = dir.0.join("symlink-otp.json");
        symlink(&valid_prep, &symlink_otp).unwrap();
        assert!(
            otp_stage_with(
                TEST_SERIAL,
                "prepare",
                &symlink_otp,
                Some(bootkey),
                &usb,
                no_calls
            )
            .is_err()
        );

        let world_writable = dir.0.join("world.json");
        fs::write(&world_writable, valid_prepare_json(&bootkey)).unwrap();
        fs::set_permissions(&world_writable, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(
            otp_stage_with(
                TEST_SERIAL,
                "prepare",
                &world_writable,
                Some(bootkey),
                &usb,
                no_calls
            )
            .is_err()
        );

        // 6. Fail closed when AUTHORIZED_BOOTKEY is None
        let none_err =
            otp_stage_with(TEST_SERIAL, "prepare", &valid_prep, None, &usb, no_calls).unwrap_err();
        assert!(
            none_err.contains("AUTHORIZED_BOOTKEY"),
            "unexpected error: {none_err}"
        );

        assert!(calls.borrow().is_empty());
    }

    #[test]
    fn otp_stage_rejects_dash_prefixed_and_empty_paths_and_passes_double_dash() {
        let dir = OwnerTempDir::new("dash-guard");
        let usb = dir.create_usb_fs_single();
        let bootkey = kes_protocol::security::AUTHORIZED_BOOTKEY.expect("bootkey present");

        // Rejects --raw and empty path before touching files or picotool.
        for bad_path in ["--raw", "-r", "-f", ""] {
            let err = otp_stage_with(
                TEST_SERIAL,
                "lock",
                Path::new(bad_path),
                Some(bootkey),
                &usb,
                |_| unreachable!("picotool must not run for rejected path {bad_path:?}"),
            )
            .unwrap_err();
            assert!(
                err.contains("must not start with '-'") || err.contains("must not be empty"),
                "unexpected error for {bad_path:?}: {err}"
            );
        }

        // Valid prepare JSON passes verified --bus/--address and "--" before json_path.
        let valid_prep = dir.write_owner_json("prepare.json", &valid_prepare_json(&bootkey));
        let recorded: RefCell<Vec<Vec<String>>> = RefCell::new(Vec::new());
        otp_stage_with(
            TEST_SERIAL,
            "prepare",
            &valid_prep,
            Some(bootkey),
            &usb,
            |args| {
                recorded
                    .borrow_mut()
                    .push(args.iter().map(|s| (*s).to_owned()).collect());
                match args {
                    [
                        "info",
                        "--device",
                        "--debug",
                        "--bus",
                        "1",
                        "--address",
                        "7",
                    ] => Ok(device_info_output(TEST_SERIAL, false, "A2")),
                    [
                        "otp",
                        "get",
                        "-c",
                        "1",
                        "-r",
                        "-n",
                        "--bus",
                        "1",
                        "--address",
                        "7",
                        ..,
                    ] => Ok(render_raw_rows(&[])),
                    [
                        "otp",
                        "get",
                        "-c",
                        "1",
                        "-e",
                        "-n",
                        "--bus",
                        "1",
                        "--address",
                        "7",
                        ..,
                    ] => Ok(render_ecc_rows(None)),
                    ["otp", "load", "--bus", "1", "--address", "7", "--", p]
                        if *p == valid_prep.to_str().unwrap() =>
                    {
                        Ok(String::new())
                    }
                    other => Err(format!("unexpected picotool call: {other:?}")),
                }
            },
        )
        .unwrap();

        let cmds = recorded.borrow();
        let load_cmd = cmds.last().unwrap();
        assert_eq!(
            load_cmd,
            &vec![
                "otp".to_owned(),
                "load".to_owned(),
                "--bus".to_owned(),
                "1".to_owned(),
                "--address".to_owned(),
                "7".to_owned(),
                "--".to_owned(),
                valid_prep.to_str().unwrap().to_owned(),
            ]
        );

        // Valid lock JSON requires prepared+enabled board with matching AUTHORIZED_BOOTKEY on OTP.
        let valid_lock = dir.write_owner_json("lock.json", &valid_lock_json());
        let lock_rows = [
            (0x0040, 1),
            (0x0041, 1),
            (0x0042, 1),
            (0x0043, 1),
            (0x0044, 1),
            (0x0045, 1),
            (0x0046, 1),
            (0x0047, 1),
            (0x004b, 0x0e01),
            (0x004c, 0x0e01),
            (0x004d, 0x0e01),
            (0x0f85, 0x151515),
            (0x0fff, 0x151515),
        ];
        otp_stage_with(
            TEST_SERIAL,
            "lock",
            &valid_lock,
            Some(bootkey),
            &usb,
            |args| match args {
                [
                    "info",
                    "--device",
                    "--debug",
                    "--bus",
                    "1",
                    "--address",
                    "7",
                ] => Ok(device_info_output(TEST_SERIAL, true, "A2")),
                [
                    "otp",
                    "get",
                    "-c",
                    "1",
                    "-r",
                    "-n",
                    "--bus",
                    "1",
                    "--address",
                    "7",
                    ..,
                ] => Ok(render_raw_rows(&lock_rows)),
                [
                    "otp",
                    "get",
                    "-c",
                    "1",
                    "-e",
                    "-n",
                    "--bus",
                    "1",
                    "--address",
                    "7",
                    ..,
                ] => Ok(render_ecc_rows(Some(&bootkey))),
                ["otp", "load", "--bus", "1", "--address", "7", "--", p]
                    if *p == valid_lock.to_str().unwrap() =>
                {
                    Ok(String::new())
                }
                other => Err(format!("unexpected picotool call: {other:?}")),
            },
        )
        .unwrap();
    }

    #[test]
    fn wipe_device_guards_confirmation_board_identity_unlocked_otp_and_state_region() {
        let dir = OwnerTempDir::new("wipe-guards");
        let usb = dir.create_usb_fs_single();

        // 1. Non-TTY confirmation (like </dev/null) fails closed before any USB/picotool call.
        let mut dev_null = io::Cursor::new(&b""[..]);
        let mut sink = Vec::new();
        let err = wipe_device_with(
            TEST_SERIAL,
            false,
            |s| confirm_wipe_interactive(s, false, true, &mut dev_null, &mut sink),
            &usb,
            |_| unreachable!("picotool must not run when wipe is unconfirmed"),
        )
        .unwrap_err();
        assert!(err.contains("TTY confirmation"), "unexpected error: {err}");

        // 2. Interactive TTY declining ("n\n" or empty EOF) fails closed.
        for input in [&b"n\n"[..], &b"\n"[..], &b""[..], &b"yes please\n"[..]] {
            let mut reader = io::Cursor::new(input);
            let mut prompt_out = Vec::new();
            assert!(
                wipe_device_with(
                    TEST_SERIAL,
                    false,
                    |s| confirm_wipe_interactive(s, true, true, &mut reader, &mut prompt_out),
                    &usb,
                    |_| unreachable!("picotool must not run when confirmation declined"),
                )
                .is_err()
            );
        }

        // 3. Multi-board USB ambiguity fails closed.
        let multi_usb =
            dir.create_usb_sysfs(&[("1-2", "2e8a", "000f", 1, 7), ("1-3", "2e8a", "000f", 1, 8)]);
        let multi_err = wipe_device_with(
            TEST_SERIAL,
            true,
            |_| Ok(()),
            &multi_usb,
            |_| unreachable!(),
        )
        .unwrap_err();
        assert!(
            multi_err.contains("multiple candidate"),
            "unexpected error: {multi_err}"
        );

        // 4. Locked OTP board refuses wipe.
        let locked_err = wipe_device_with(
            TEST_SERIAL,
            true,
            |_| Ok(()),
            &usb,
            |args| match args {
                [
                    "info",
                    "--device",
                    "--debug",
                    "--bus",
                    "1",
                    "--address",
                    "7",
                ] => Ok(device_info_output(TEST_SERIAL, true, "A2")),
                ["otp", "get", "-c", "1", "-r", "-n", ..] => Ok(render_raw_rows(&[(0x0040, 1)])),
                ["otp", "get", "-c", "1", "-e", "-n", ..] => Ok(render_ecc_rows(None)),
                other => Err(format!("unexpected call on locked board: {other:?}")),
            },
        )
        .unwrap_err();
        assert!(
            locked_err.contains("wipe refused"),
            "unexpected error: {locked_err}"
        );

        // 5. Confirmed unlocked board erases ONLY state_region (0x10100000..0x10308000), never -a.
        let mut yes_reader = io::Cursor::new(&b"yes\n"[..]);
        let mut prompt = Vec::new();
        let erase_calls: RefCell<Vec<Vec<String>>> = RefCell::new(Vec::new());
        wipe_device_with(
            TEST_SERIAL,
            false,
            |s| confirm_wipe_interactive(s, true, true, &mut yes_reader, &mut prompt),
            &usb,
            |args| {
                if args.first() == Some(&"erase") {
                    erase_calls
                        .borrow_mut()
                        .push(args.iter().map(|s| (*s).to_owned()).collect());
                }
                match args {
                    [
                        "info",
                        "--device",
                        "--debug",
                        "--bus",
                        "1",
                        "--address",
                        "7",
                    ] => Ok(device_info_output(TEST_SERIAL, false, "A2")),
                    [
                        "otp",
                        "get",
                        "-c",
                        "1",
                        "-r",
                        "-n",
                        "--bus",
                        "1",
                        "--address",
                        "7",
                        ..,
                    ] => Ok(render_raw_rows(&[])),
                    [
                        "otp",
                        "get",
                        "-c",
                        "1",
                        "-e",
                        "-n",
                        "--bus",
                        "1",
                        "--address",
                        "7",
                        ..,
                    ] => Ok(render_ecc_rows(None)),
                    [
                        "erase",
                        "-r",
                        "0x10100000",
                        "0x10308000",
                        "--bus",
                        "1",
                        "--address",
                        "7",
                    ] => Ok(String::new()),
                    other => Err(format!("unexpected picotool call: {other:?}")),
                }
            },
        )
        .unwrap();

        let prompt_str = String::from_utf8(prompt).unwrap();
        assert!(prompt_str.contains(TEST_SERIAL));
        assert_eq!(
            erase_calls.borrow().as_slice(),
            &[vec![
                "erase".to_owned(),
                "-r".to_owned(),
                "0x10100000".to_owned(),
                "0x10308000".to_owned(),
                "--bus".to_owned(),
                "1".to_owned(),
                "--address".to_owned(),
                "7".to_owned(),
            ]]
        );
    }

    impl OwnerTempDir {
        fn create_usb_fs_single(&self) -> PathBuf {
            self.create_usb_sysfs(&[("1-2", "2e8a", "000f", 1, 7)])
        }
    }
}
