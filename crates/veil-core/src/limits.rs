//! Configurable scan limits. The defaults are also the ceilings: they equal the
//! bounds that were hard-coded before limits became configurable.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScanLimits {
    /// Bytes per file.
    pub max_file_size: u64,
    /// Pixels per decoded image.
    pub max_image_pixels: u64,
    /// Entries per scan.
    pub max_files: usize,
    /// Total bytes read per scan.
    pub max_batch_size: u64,
    /// Findings per file. One extra finding is kept to mark the limit as reached.
    pub max_findings: usize,
    /// Nesting depth of ZIP archives.
    pub max_archive_depth: u8,
    /// Total expanded bytes of archive members per file.
    pub max_archive_expanded: u64,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self::CEILING
    }
}

impl ScanLimits {
    /// Largest accepted value of every field.
    pub const CEILING: ScanLimits = ScanLimits {
        max_file_size: 100_000_000,
        max_image_pixels: 50_000_000,
        max_files: 10_000,
        max_batch_size: 1_000_000_000,
        max_findings: 1_000,
        max_archive_depth: 3,
        max_archive_expanded: 500_000_000,
    };

    /// camelCase field names, in validation order.
    pub const FIELDS: [&'static str; 7] = [
        "maxFileSize",
        "maxImagePixels",
        "maxFiles",
        "maxBatchSize",
        "maxFindings",
        "maxArchiveDepth",
        "maxArchiveExpanded",
    ];

    /// Value of a field by its camelCase name.
    pub fn get(&self, field: &str) -> Option<u64> {
        Some(match field {
            "maxFileSize" => self.max_file_size,
            "maxImagePixels" => self.max_image_pixels,
            "maxFiles" => self.max_files as u64,
            "maxBatchSize" => self.max_batch_size,
            "maxFindings" => self.max_findings as u64,
            "maxArchiveDepth" => u64::from(self.max_archive_depth),
            "maxArchiveExpanded" => self.max_archive_expanded,
            _ => return None,
        })
    }

    /// Checks every field is between 1 and its ceiling. Reports the first
    /// offending field in [`Self::FIELDS`] order.
    pub fn validate(&self) -> Result<()> {
        for field in Self::FIELDS {
            let value = self.get(field).unwrap();
            if value == 0 || value > Self::CEILING.get(field).unwrap() {
                return Err(Error::InvalidLimit { field });
            }
        }
        Ok(())
    }

    /// Sets one field by its camelCase name. Rejects zero, values above the
    /// ceiling and unknown names, leaving `self` unchanged.
    pub fn set(&mut self, field: &str, value: u64) -> Result<()> {
        let Some(&name) = Self::FIELDS.iter().find(|f| **f == field) else {
            return Err(Error::InvalidLimit { field: "unknown" });
        };
        let invalid = Error::InvalidLimit { field: name };
        if value == 0 || value > Self::CEILING.get(name).unwrap() {
            return Err(invalid);
        }
        match name {
            "maxFileSize" => self.max_file_size = value,
            "maxImagePixels" => self.max_image_pixels = value,
            "maxFiles" => self.max_files = usize::try_from(value).map_err(|_| invalid)?,
            "maxBatchSize" => self.max_batch_size = value,
            "maxFindings" => self.max_findings = usize::try_from(value).map_err(|_| invalid)?,
            "maxArchiveDepth" => {
                self.max_archive_depth = u8::try_from(value).map_err(|_| invalid)?
            }
            _ => self.max_archive_expanded = value,
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn defaults_equal_former_constants() {
        let d = ScanLimits::default();
        assert_eq!(d.max_file_size, 100_000_000);
        assert_eq!(d.max_image_pixels, 50_000_000);
        assert_eq!(d.max_files, 10_000);
        assert_eq!(d.max_batch_size, 1_000_000_000);
        assert_eq!(d.max_findings, 1_000);
        assert_eq!(d.max_archive_depth, 3);
        assert_eq!(d.max_archive_expanded, 500_000_000);
        assert!(d.validate().is_ok());
    }
    #[test]
    fn validate_reports_first_offending_field() {
        let mut l = ScanLimits {
            max_files: 0,
            max_archive_depth: 4,
            ..Default::default()
        };
        assert_eq!(l.validate(), Err(Error::InvalidLimit { field: "maxFiles" }));
        l.max_files = 1;
        assert_eq!(
            l.validate(),
            Err(Error::InvalidLimit {
                field: "maxArchiveDepth"
            })
        );
    }
    #[test]
    fn set_checks_range_and_name() {
        let mut l = ScanLimits::default();
        l.set("maxFindings", 5).unwrap();
        assert_eq!(l.max_findings, 5);
        assert_eq!(
            l.set("maxFiles", 10_001),
            Err(Error::InvalidLimit { field: "maxFiles" })
        );
        assert_eq!(
            l.set("maxFileSize", 0),
            Err(Error::InvalidLimit {
                field: "maxFileSize"
            })
        );
        assert!(l.set("other", 1).is_err());
        assert_eq!(l.max_files, 10_000);
        let json = serde_json::to_value(l).unwrap();
        let mut keys: Vec<_> = json.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        let mut fields: Vec<_> = ScanLimits::FIELDS.iter().map(|f| f.to_string()).collect();
        fields.sort();
        assert_eq!(keys, fields);
        for f in ScanLimits::FIELDS {
            assert_eq!(json[f].as_u64(), l.get(f));
        }
    }
}
