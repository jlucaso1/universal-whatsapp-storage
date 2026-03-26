//! Compatibility report — measures import/export coverage for each library
//! against the canonical CanonicalSession model.

use std::fmt;

/// A single field or collection in the canonical model
#[derive(Debug, Clone)]
pub struct FieldReport {
    pub name: &'static str,
    pub category: FieldCategory,
    pub import_status: Status,
    pub export_status: Status,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldCategory {
    /// Core cryptographic keys required for session to function
    CoreCrypto,
    /// Additional device metadata
    DeviceMeta,
    /// Sub-collections of the session
    Collection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Fully supported
    Full,
    /// Partially supported (with note)
    Partial,
    /// Not implemented / always empty
    Missing,
    /// Entire library is not implemented
    Unimplemented,
}

impl Status {
    pub fn symbol(&self) -> &'static str {
        match self {
            Status::Full => "FULL",
            Status::Partial => "PARTIAL",
            Status::Missing => "MISSING",
            Status::Unimplemented => "N/A",
        }
    }

    pub fn is_supported(&self) -> bool {
        matches!(self, Status::Full | Status::Partial)
    }
}

/// Report for one library
#[derive(Debug, Clone)]
pub struct LibraryReport {
    pub name: &'static str,
    pub fields: Vec<FieldReport>,
}

impl LibraryReport {
    pub fn total_fields(&self) -> usize {
        self.fields.len()
    }

    pub fn import_full(&self) -> usize {
        self.fields
            .iter()
            .filter(|f| f.import_status == Status::Full)
            .count()
    }

    pub fn import_partial(&self) -> usize {
        self.fields
            .iter()
            .filter(|f| f.import_status == Status::Partial)
            .count()
    }

    pub fn import_missing(&self) -> usize {
        self.fields
            .iter()
            .filter(|f| f.import_status == Status::Missing)
            .count()
    }

    pub fn export_full(&self) -> usize {
        self.fields
            .iter()
            .filter(|f| f.export_status == Status::Full)
            .count()
    }

    pub fn export_partial(&self) -> usize {
        self.fields
            .iter()
            .filter(|f| f.export_status == Status::Partial)
            .count()
    }

    pub fn export_missing(&self) -> usize {
        self.fields
            .iter()
            .filter(|f| f.export_status == Status::Missing)
            .count()
    }

    /// Percentage of fields with Full or Partial import support
    pub fn import_coverage_pct(&self) -> f64 {
        let supported = self
            .fields
            .iter()
            .filter(|f| f.import_status.is_supported())
            .count();
        if self.total_fields() == 0 {
            return 0.0;
        }
        (supported as f64 / self.total_fields() as f64) * 100.0
    }

    /// Percentage of fields with Full or Partial export support
    pub fn export_coverage_pct(&self) -> f64 {
        let supported = self
            .fields
            .iter()
            .filter(|f| f.export_status.is_supported())
            .count();
        if self.total_fields() == 0 {
            return 0.0;
        }
        (supported as f64 / self.total_fields() as f64) * 100.0
    }

    /// Weighted score: core crypto fields count 3x, collections 2x, metadata 1x
    pub fn weighted_import_score(&self) -> f64 {
        let (score, max) = self.weighted_score(|f| &f.import_status);
        if max == 0.0 {
            return 0.0;
        }
        (score / max) * 100.0
    }

    pub fn weighted_export_score(&self) -> f64 {
        let (score, max) = self.weighted_score(|f| &f.export_status);
        if max == 0.0 {
            return 0.0;
        }
        (score / max) * 100.0
    }

    fn weighted_score(&self, status_fn: impl Fn(&FieldReport) -> &Status) -> (f64, f64) {
        let mut score = 0.0;
        let mut max = 0.0;
        for field in &self.fields {
            let weight = match field.category {
                FieldCategory::CoreCrypto => 3.0,
                FieldCategory::Collection => 2.0,
                FieldCategory::DeviceMeta => 1.0,
            };
            max += weight;
            match status_fn(field) {
                Status::Full => score += weight,
                Status::Partial => score += weight * 0.5,
                _ => {}
            }
        }
        (score, max)
    }
}

/// Full compatibility report
#[derive(Debug)]
pub struct CompatibilityReport {
    pub libraries: Vec<LibraryReport>,
}

impl fmt::Display for CompatibilityReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "=== Universal WhatsApp Storage — Compatibility Report ==="
        )?;
        writeln!(f)?;

        for lib in &self.libraries {
            writeln!(f, "--- {} ---", lib.name)?;
            writeln!(
                f,
                "  Import: {:.0}% coverage ({} full, {} partial, {} missing)",
                lib.import_coverage_pct(),
                lib.import_full(),
                lib.import_partial(),
                lib.import_missing()
            )?;
            writeln!(
                f,
                "  Export: {:.0}% coverage ({} full, {} partial, {} missing)",
                lib.export_coverage_pct(),
                lib.export_full(),
                lib.export_partial(),
                lib.export_missing()
            )?;
            writeln!(
                f,
                "  Weighted import score: {:.0}%",
                lib.weighted_import_score()
            )?;
            writeln!(
                f,
                "  Weighted export score: {:.0}%",
                lib.weighted_export_score()
            )?;
            writeln!(f)?;

            // Show missing fields
            let missing_import: Vec<_> = lib
                .fields
                .iter()
                .filter(|field| field.import_status == Status::Missing)
                .collect();
            if !missing_import.is_empty() {
                writeln!(f, "  Missing imports:")?;
                for field in &missing_import {
                    writeln!(f, "    - {} ({:?})", field.name, field.category)?;
                }
                writeln!(f)?;
            }

            let missing_export: Vec<_> = lib
                .fields
                .iter()
                .filter(|field| field.export_status == Status::Missing)
                .collect();
            if !missing_export.is_empty() {
                writeln!(f, "  Missing exports:")?;
                for field in &missing_export {
                    writeln!(f, "    - {} ({:?})", field.name, field.category)?;
                }
                writeln!(f)?;
            }
        }

        // Cross-library migration matrix
        writeln!(f, "--- Migration Compatibility Matrix ---")?;
        writeln!(f, "  (source → destination: fields that survive roundtrip)")?;
        writeln!(f)?;

        let implemented: Vec<_> = self
            .libraries
            .iter()
            .filter(|l| l.import_coverage_pct() > 0.0)
            .collect();

        for src in &implemented {
            for dst in &implemented {
                if std::ptr::eq(*src, *dst) {
                    continue;
                }
                let mut preserved = 0;
                let mut total = 0;
                for (i, src_field) in src.fields.iter().enumerate() {
                    if src_field.import_status.is_supported() {
                        total += 1;
                        if let Some(dst_field) = dst.fields.get(i) {
                            if dst_field.export_status.is_supported() {
                                preserved += 1;
                            }
                        }
                    }
                }
                if total > 0 {
                    writeln!(
                        f,
                        "  {} → {}: {}/{} fields ({:.0}%)",
                        src.name,
                        dst.name,
                        preserved,
                        total,
                        (preserved as f64 / total as f64) * 100.0
                    )?;
                }
            }
        }

        Ok(())
    }
}

use FieldCategory::*;
use Status::*;

/// Build the current compatibility report based on actual implementation state.
/// This function is the single source of truth — update it when parsers change.
pub fn generate_report() -> CompatibilityReport {
    // All fields in the canonical model
    let field_defs: Vec<(&'static str, FieldCategory)> = vec![
        // Core crypto (session won't work without these)
        ("noise_key_public", CoreCrypto),
        ("noise_key_private", CoreCrypto),
        ("identity_key_public", CoreCrypto),
        ("identity_key_private", CoreCrypto),
        ("signed_pre_key", CoreCrypto),
        ("signed_pre_key_id", CoreCrypto),
        ("signed_pre_key_signature", CoreCrypto),
        ("signed_pre_key_private", CoreCrypto),
        ("registration_id", CoreCrypto),
        // Device metadata
        ("jid", DeviceMeta),
        ("lid", DeviceMeta),
        ("phone_number", DeviceMeta),
        ("pre_key_id_offset", DeviceMeta),
        ("next_pre_key_id", DeviceMeta),
        ("adv_secret_key", DeviceMeta),
        ("adv_account_sig_key", DeviceMeta),
        ("adv_account_sig", DeviceMeta),
        ("adv_device_sig", DeviceMeta),
        ("account_bytes", DeviceMeta),
        ("platform", DeviceMeta),
        ("business_name", DeviceMeta),
        ("push_name", DeviceMeta),
        ("edge_routing_info", DeviceMeta),
        ("props_hash", DeviceMeta),
        // Collections
        ("identity_keys", Collection),
        ("pre_keys", Collection),
        ("sessions", Collection),
        ("sender_keys", Collection),
        ("app_state_keys", Collection),
        ("app_state_versions", Collection),
        ("lid_mappings", Collection),
        ("privacy_tokens", Collection),
        ("message_secrets", Collection),
        ("tc_tokens", Collection),
        ("contacts", Collection),
        ("chat_settings", Collection),
        ("paired_devices", Collection),
    ];

    CompatibilityReport {
        libraries: (0..4)
            .map(|i| build_report_from_data(i, &field_defs))
            .collect(),
    }
}

/// Coverage data: (field_name, import_status, export_status)
/// Use `M` for Missing, `F` for Full, `P` for Partial to keep tables compact.
const M: Status = Missing;
const F: Status = Full;
const P: Status = Partial;

//                                         Baileys     Sigilo      whatsapp-rust  whatsmeow
//                                         imp  exp    imp  exp    imp  exp       imp  exp
const COVERAGE: &[(&str, [(Status, Status); 4])] = &[
    // Core crypto
    ("noise_key_public", [(F, F), (F, F), (F, F), (F, F)]),
    ("noise_key_private", [(F, F), (F, F), (F, F), (F, F)]),
    ("identity_key_public", [(F, F), (F, F), (F, F), (F, F)]),
    ("identity_key_private", [(P, F), (P, F), (F, F), (F, F)]),
    ("signed_pre_key", [(F, F), (F, F), (F, F), (F, F)]),
    ("signed_pre_key_id", [(F, F), (F, F), (F, F), (F, F)]),
    ("signed_pre_key_signature", [(F, F), (F, F), (F, F), (F, F)]),
    ("signed_pre_key_private", [(P, F), (P, F), (F, F), (F, F)]),
    ("registration_id", [(F, F), (F, F), (F, F), (F, F)]),
    // Device metadata
    ("jid", [(F, F), (F, F), (F, F), (F, F)]),
    ("lid", [(F, F), (P, M), (F, F), (F, F)]),
    ("phone_number", [(F, F), (F, M), (F, F), (F, F)]),
    ("pre_key_id_offset", [(F, F), (F, M), (M, M), (M, M)]),
    ("next_pre_key_id", [(F, F), (F, M), (F, F), (M, M)]),
    ("adv_secret_key", [(F, F), (M, M), (F, F), (F, F)]),
    ("adv_account_sig_key", [(F, F), (F, M), (F, F), (F, F)]),
    ("adv_account_sig", [(F, F), (F, M), (F, F), (F, F)]),
    ("adv_device_sig", [(F, F), (F, M), (F, F), (F, F)]),
    ("account_bytes", [(F, F), (F, M), (F, F), (F, F)]),
    ("platform", [(F, F), (F, F), (F, F), (F, F)]),
    ("business_name", [(F, F), (M, M), (M, M), (F, F)]),
    ("push_name", [(F, F), (M, M), (F, F), (F, F)]),
    ("edge_routing_info", [(F, F), (F, M), (F, F), (M, M)]),
    ("props_hash", [(F, F), (M, M), (F, F), (M, M)]),
    // Collections
    ("identity_keys", [(F, F), (F, F), (F, F), (F, F)]),
    ("pre_keys", [(F, F), (F, F), (F, F), (F, F)]),
    ("sessions", [(F, F), (F, F), (F, F), (F, F)]),
    ("sender_keys", [(F, F), (F, F), (F, F), (F, F)]),
    ("app_state_keys", [(F, F), (F, F), (F, F), (F, F)]),
    ("app_state_versions", [(F, F), (F, M), (F, F), (F, F)]),
    ("lid_mappings", [(F, F), (F, F), (F, F), (F, F)]),
    ("privacy_tokens", [(F, F), (M, M), (M, M), (F, F)]),
    ("message_secrets", [(F, F), (M, M), (M, M), (F, F)]),
    ("tc_tokens", [(F, F), (M, M), (F, F), (M, M)]),
    ("contacts", [(F, F), (F, F), (M, M), (F, F)]),
    ("chat_settings", [(F, F), (M, M), (M, M), (F, F)]),
    ("paired_devices", [(F, F), (F, M), (M, M), (M, M)]),
];

const LIBRARY_NAMES: [&str; 4] = ["Baileys", "Sigilo", "whatsapp-rust", "whatsmeow"];

fn build_report_from_data(
    lib_index: usize,
    fields: &[(&'static str, FieldCategory)],
) -> LibraryReport {
    let reports = fields
        .iter()
        .map(|&(name, cat)| {
            let (imp, exp) = COVERAGE
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, statuses)| statuses[lib_index])
                .unwrap_or((Missing, Missing));
            FieldReport {
                name,
                category: cat,
                import_status: imp,
                export_status: exp,
            }
        })
        .collect();
    LibraryReport {
        name: LIBRARY_NAMES[lib_index],
        fields: reports,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_report_runs() {
        let report = generate_report();
        assert_eq!(report.libraries.len(), 4);
        println!("{}", report);
    }

    #[test]
    fn test_baileys_has_core_crypto_coverage() {
        let report = generate_report();
        let baileys = &report.libraries[0];
        assert_eq!(baileys.name, "Baileys");

        // All 9 core crypto fields should be at least partial
        let core_fields: Vec<_> = baileys
            .fields
            .iter()
            .filter(|f| f.category == FieldCategory::CoreCrypto)
            .collect();
        assert_eq!(core_fields.len(), 9);
        for field in &core_fields {
            assert!(
                field.import_status.is_supported(),
                "Baileys should support importing core field: {}",
                field.name
            );
        }
    }

    #[test]
    fn test_sigilo_has_core_crypto_coverage() {
        let report = generate_report();
        let sigilo = &report.libraries[1];
        assert_eq!(sigilo.name, "Sigilo");

        let core_fields: Vec<_> = sigilo
            .fields
            .iter()
            .filter(|f| f.category == FieldCategory::CoreCrypto)
            .collect();
        for field in &core_fields {
            assert!(
                field.import_status.is_supported(),
                "Sigilo should support importing core field: {}",
                field.name
            );
        }
    }

    #[test]
    fn test_whatsmeow_has_core_crypto_coverage() {
        let report = generate_report();
        let whatsmeow = &report.libraries[3];
        assert_eq!(whatsmeow.name, "whatsmeow");

        // Whatsmeow should have significant import coverage
        assert!(
            whatsmeow.import_coverage_pct() > 50.0,
            "whatsmeow import coverage should be > 50%, got {:.1}%",
            whatsmeow.import_coverage_pct()
        );

        // All core crypto fields should be at least partial
        let core_fields: Vec<_> = whatsmeow
            .fields
            .iter()
            .filter(|f| f.category == FieldCategory::CoreCrypto)
            .collect();
        for field in &core_fields {
            assert!(
                field.import_status.is_supported(),
                "whatsmeow should support importing core field: {}",
                field.name
            );
        }
    }

    #[test]
    fn test_weighted_scores_are_reasonable() {
        let report = generate_report();
        let baileys = &report.libraries[0];
        // Baileys has full core crypto import, so weighted score should be > 50%
        assert!(
            baileys.weighted_import_score() > 50.0,
            "Baileys weighted import score should be > 50%, got {:.1}%",
            baileys.weighted_import_score()
        );
    }
}
