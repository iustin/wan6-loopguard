// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Iustin Pop

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

/// Default route protocol ID for wan6-loopguard.
///
/// Protocol ID 201 lies in the unassigned 193-254 range of Linux
/// `uapi/linux/rtnetlink.h` and `iproute2`'s `rt_protos` table.
pub const DEFAULT_PROTO: u8 = 201;

/// Kernel and standard routing-daemon protocols (from Linux
/// `uapi/linux/rtnetlink.h` and `iproute2`'s `rt_protos`) that must not be
/// used as a guard protocol, because cleanup/reconciliation deletes guard
/// routes tagged with the configured protocol ID.
const RESERVED_PROTOS: &[(u8, &str)] = &[
    (0, "unspec"),
    (1, "redirect"),
    (2, "kernel"),
    (3, "boot"),
    (4, "static"),
    (8, "gated"),
    (9, "ra"),
    (10, "mrt"),
    (11, "zebra"),
    (12, "bird"),
    (13, "dnrouted"),
    (14, "xorp"),
    (15, "ntk"),
    (16, "dhcp"),
    (17, "mrouted"),
    (18, "keepalived"),
    (42, "babel"),
    (84, "ovn"),
    (99, "openr"),
    (186, "bgp"),
    (187, "isis"),
    (188, "ospf"),
    (189, "rip"),
    (192, "eigrp"),
];

/// Mapping between numeric route protocol IDs and symbolic iproute2 names.
#[derive(Debug, Default, Clone)]
pub struct ProtoTable {
    by_id: BTreeMap<u8, String>,
    by_name: HashMap<String, u8>,
}

impl ProtoTable {
    /// Load protocol mappings from the standard iproute2 search locations,
    /// matching iproute2 6.x precedence (`/etc/iproute2` overrides
    /// `/usr/share/iproute2`).
    pub fn load_system() -> Self {
        let roots = [Path::new("/usr/share/iproute2"), Path::new("/etc/iproute2")];
        Self::load_from_roots(&roots)
    }

    /// Load protocol mappings from an ordered list of iproute2 directories
    /// (lowest precedence first, e.g. `[/usr/share/iproute2, /etc/iproute2]`).
    ///
    /// Mirrors `iproute2` 6.x semantics: if a higher-precedence `rt_protos`
    /// base file exists (e.g. `/etc/iproute2/rt_protos`), it is loaded instead
    /// of lower-precedence base files, followed by `rt_protos.d/*.conf` drop-ins
    /// from lowest to highest precedence.
    pub fn load_from_roots(roots: &[&Path]) -> Self {
        let mut table = Self::default();
        if let Some(base_file) = roots
            .iter()
            .rev()
            .map(|r| r.join("rt_protos"))
            .find(|p| p.is_file())
        {
            table.load_file(&base_file);
        }
        for root in roots {
            table.load_dropin_dir(&root.join("rt_protos.d"));
        }
        table
    }

    /// Look up the symbolic name for a protocol ID, if known.
    pub fn name_for(&self, id: u8) -> Option<&str> {
        self.by_id.get(&id).map(String::as_str)
    }

    /// Format a protocol ID with its symbolic name if available.
    pub fn format_proto(&self, id: u8) -> String {
        match self.name_for(id) {
            Some(name) => format!("{name} ({id})"),
            None => id.to_string(),
        }
    }

    /// Parse and validate a `--proto` argument (numeric ID or symbolic name),
    /// rejecting reserved kernel/standard protocol identifiers.
    pub fn resolve_safe_proto(&self, spec: &str) -> Result<u8, String> {
        let spec = spec.trim();
        if spec.is_empty() {
            return Err("protocol value cannot be empty".to_string());
        }

        if let Some(id) = parse_numeric_proto(spec)? {
            check_not_reserved(id)?;
            return Ok(id);
        }

        if let Some(&id) = self.by_name.get(spec) {
            check_not_reserved(id)?;
            return Ok(id);
        }

        if let Some((id, name)) = RESERVED_PROTOS.iter().find(|(_, name)| *name == spec) {
            return Err(format!(
                "protocol '{name}' ({id}) is reserved and cannot be used safely"
            ));
        }

        Err(format!(
            "unknown protocol '{spec}' (not a valid number 1-255 and not found in rt_protos / rt_protos.d/*.conf)"
        ))
    }

    fn load_dropin_dir(&mut self, dir: &Path) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };

        let mut files: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("conf"))
            .collect();
        files.sort();

        for path in files {
            self.load_file(&path);
        }
    }

    fn load_file(&mut self, path: &Path) {
        let Ok(contents) = fs::read_to_string(path) else {
            return;
        };
        for line in contents.lines() {
            if let Some((id, name)) = parse_rt_protos_line(line) {
                self.insert(id, name);
            }
        }
    }

    /// Construct a `ProtoTable` directly from `(id, name)` pairs in unit tests.
    #[cfg(test)]
    pub fn from_entries(entries: &[(u8, &str)]) -> Self {
        let mut table = Self::default();
        for &(id, name) in entries {
            table.insert(id, name.to_string());
        }
        table
    }

    fn insert(&mut self, id: u8, name: String) {
        if let Some(old_id) = self.by_name.insert(name.clone(), id) {
            if old_id != id && self.by_id.get(&old_id) == Some(&name) {
                self.by_id.remove(&old_id);
            }
        }
        if let Some(old_name) = self.by_id.insert(id, name) {
            if self.by_name.get(&old_name) == Some(&id) {
                self.by_name.remove(&old_name);
            }
        }
    }
}

/// Check whether a numeric protocol ID is reserved by the kernel or standard
/// routing infrastructure.
pub fn reserved_proto_name(id: u8) -> Option<&'static str> {
    RESERVED_PROTOS
        .iter()
        .find(|(reserved, _)| *reserved == id)
        .map(|(_, name)| *name)
}

fn check_not_reserved(id: u8) -> Result<(), String> {
    if let Some(name) = reserved_proto_name(id) {
        return Err(format!(
            "protocol {id} ({name}) is reserved and cannot be used safely"
        ));
    }
    Ok(())
}

/// Attempt to parse `spec` as a numeric protocol ID (decimal or `0x` hex).
/// Returns `Ok(None)` when `spec` does not look like a number so callers can
/// fall back to symbolic name lookup.
fn parse_numeric_proto(spec: &str) -> Result<Option<u8>, String> {
    if let Some(hex) = spec.strip_prefix("0x").or_else(|| spec.strip_prefix("0X")) {
        if !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return u8::from_str_radix(hex, 16)
                .map(Some)
                .map_err(|_| format!("protocol ID '{spec}' out of range (valid: 1-255)"));
        }
    }

    let looks_numeric = spec.chars().all(|c| c.is_ascii_digit())
        || spec
            .strip_prefix('-')
            .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()));

    if !looks_numeric {
        return Ok(None);
    }

    spec.parse::<u8>()
        .map(Some)
        .map_err(|_| format!("protocol ID '{spec}' out of range (valid: 1-255)"))
}

fn parse_rt_protos_line(line: &str) -> Option<(u8, String)> {
    let without_comment = line.split('#').next()?.trim();
    if without_comment.is_empty() {
        return None;
    }

    let mut parts = without_comment.split_whitespace();
    let id_str = parts.next()?;
    let name = parts.next()?;
    let id = parse_numeric_proto(id_str).ok().flatten()?;
    Some((id, name.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "wan6-loopguard-{label}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn loads_rt_protos_and_dropins_with_precedence() {
        let base = make_temp_dir("precedence");
        let usr_share = base.join("usr_share");
        let etc = base.join("etc");
        fs::create_dir_all(usr_share.join("rt_protos.d")).unwrap();
        fs::create_dir_all(etc.join("rt_protos.d")).unwrap();

        fs::write(
            usr_share.join("rt_protos"),
            "# comment\n2\tkernel\n186\tbgp\n201\toldname\n",
        )
        .unwrap();
        // Non-.conf file must be ignored just like iproute2 does.
        fs::write(
            etc.join("rt_protos.d/ignored.txt"),
            "202\tshould-not-load\n",
        )
        .unwrap();
        fs::write(
            etc.join("rt_protos.d/wan6-loopguard.conf"),
            "# Custom protocol\n201\twan6-loopguard # inline comment\n0xca\tcustom-hex\n",
        )
        .unwrap();

        let table = ProtoTable::load_from_roots(&[&usr_share, &etc]);

        assert_eq!(table.name_for(2), Some("kernel"));
        assert_eq!(table.name_for(186), Some("bgp"));
        assert_eq!(table.name_for(201), Some("wan6-loopguard"));
        assert_eq!(table.name_for(202), Some("custom-hex"));
        assert_eq!(table.resolve_safe_proto("wan6-loopguard"), Ok(201));
        assert_eq!(table.resolve_safe_proto("custom-hex"), Ok(202));
        assert_eq!(table.resolve_safe_proto("201"), Ok(201));
        assert_eq!(table.resolve_safe_proto("0xc9"), Ok(201));
        assert!(table.resolve_safe_proto("oldname").is_err());
        assert!(table.resolve_safe_proto("should-not-load").is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rejects_reserved_and_invalid_protocols() {
        let mut table = ProtoTable::default();
        table.insert(2, "kernel".to_string());
        table.insert(4, "static".to_string());
        table.insert(9, "ra".to_string());
        table.insert(201, "wan6-loopguard".to_string());

        for bad in [
            "0",
            "1",
            "2",
            "3",
            "4",
            "9",
            "11",
            "12",
            "16",
            "42",
            "186",
            "unspec",
            "redirect",
            "kernel",
            "boot",
            "static",
            "ra",
            "zebra",
            "bird",
            "dhcp",
            "babel",
            "bgp",
            "256",
            "-1",
            "",
            "nonexistent",
        ] {
            assert!(
                table.resolve_safe_proto(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }

        assert_eq!(table.resolve_safe_proto("201"), Ok(201));
        assert_eq!(table.resolve_safe_proto("wan6-loopguard"), Ok(201));
    }

    #[test]
    fn remapping_name_to_new_id_clears_stale_reverse_entry() {
        let mut table = ProtoTable::default();
        table.insert(201, "wan6-loopguard".to_string());
        table.insert(202, "wan6-loopguard".to_string());
        assert_eq!(table.name_for(201), None);
        assert_eq!(table.name_for(202), Some("wan6-loopguard"));
        assert_eq!(table.resolve_safe_proto("wan6-loopguard"), Ok(202));
    }
}
