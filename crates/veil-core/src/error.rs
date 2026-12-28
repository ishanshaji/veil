//! Typed job errors. Payloads hold only numbers and static field names, so an
//! error can never carry a path, file contents or a finding value.
use crate::ScanLimits;
use serde::{ser::SerializeStruct, Serialize, Serializer};

/// Broad kind of an [`Error`], used by callers to pick a reaction or exit code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    Input,
    Limit,
    Unsupported,
    SourceChanged,
    ExternalTool,
    Cancelled,
    Internal,
}

impl Class {
    /// Snake-case name, identical to the serialized form.
    pub fn as_str(self) -> &'static str {
        match self {
            Class::Input => "input",
            Class::Limit => "limit",
            Class::Unsupported => "unsupported",
            Class::SourceChanged => "source_changed",
            Class::ExternalTool => "external_tool",
            Class::Cancelled => "cancelled",
            Class::Internal => "internal",
        }
    }
}

macro_rules! errors {
    (
        payload { $($pv:ident { $pf:ident : $pt:ty } => $pcode:literal, $pclass:ident;)* }
        unit { $($v:ident => $code:literal, $class:ident, $msg:literal;)* }
    ) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Error {
            $($pv { $pf: $pt },)*
            $($v,)*
        }
        impl Error {
            /// Every variant without a payload, in declaration order.
            #[doc(hidden)]
            pub const UNIT: &'static [Error] = &[$(Error::$v,)*];
            /// Stable, machine-readable identifier of this error kind.
            pub fn code(&self) -> &'static str {
                match self {
                    $(Error::$pv { .. } => $pcode,)*
                    $(Error::$v => $code,)*
                }
            }
            pub fn class(&self) -> Class {
                match self {
                    $(Error::$pv { .. } => Class::$pclass,)*
                    $(Error::$v => Class::$class,)*
                }
            }
            fn fixed_message(&self) -> Option<&'static str> {
                match self {
                    $(Error::$v => Some($msg),)*
                    _ => None,
                }
            }
        }
    };
}

errors! {
    payload {
        InvalidLimit { field: &'static str } => "invalid_limit", Input;
        FileTooLarge { limit: u64 } => "file_too_large", Limit;
        ImageTooLarge { limit: u64 } => "image_too_large", Limit;
        FileLimit { limit: usize } => "file_limit", Limit;
        BatchTooLarge { limit: u64 } => "batch_too_large", Limit;
        ArchiveDepth { limit: u8 } => "archive_depth", Limit;
        ArchiveExpansion { limit: u64 } => "archive_expansion", Limit;
    }
    unit {
        // Input
        UnknownPolicy => "unknown_policy", Input, "Unknown policy";
        UnknownFile => "unknown_file", Input, "Unknown file";
        InvalidFinding => "invalid_finding", Input, "Invalid finding";
        InvalidRegion => "invalid_region", Input, "Invalid region";
        SelectRegions => "select_regions", Input, "Select 1–1000 regions";
        SelectFindings => "select_findings", Input, "Select findings";
        DetectionOnly => "detection_only", Input, "Detection only";
        NoImage => "no_image", Input, "No image";
        NoRegions => "no_regions", Input, "No regions detected";
        ChooseReportFormat => "choose_report_format", Input, "Choose json, html, pdf or text";
        ChooseNewReportFilename => "choose_new_report_filename", Input, "Choose a new report filename";
        LocalFilesOnly => "local_files_only", Input, "Local files only";
        LocalFoldersOnly => "local_folders_only", Input, "Local folders only";
        ConfirmationFailed => "confirmation_failed", Input, "Confirmation failed";
        NothingToRescan => "nothing_to_rescan", Input, "Nothing to rescan";
        // Limit
        ArchiveEntryOrFindingLimit => "archive_entry_or_finding_limit", Limit, "Archive entry or finding limit";
        OcrFindingLimit => "ocr_finding_limit", Limit, "OCR finding limit";
        OcrLineLimit => "ocr_line_limit", Limit, "OCR line limit";
        GitleaksFindingLimit => "gitleaks_finding_limit", Limit, "Gitleaks finding limit";
        GitleaksLineLimit => "gitleaks_line_limit", Limit, "Gitleaks line limit";
        ParserOutputLimit => "parser_output_limit", Limit, "Parser output limit";
        // Unsupported
        Unsupported => "unsupported", Unsupported, "Unsupported";
        NotUtf8 => "not_utf8", Unsupported, "Not UTF-8";
        ExtensionMismatch => "extension_mismatch", Unsupported, "Extension mismatch";
        InvalidImage => "invalid_image", Unsupported, "Invalid image";
        FormatError => "format_error", Unsupported, "Format error";
        OrientationError => "orientation_error", Unsupported, "Orientation error";
        UnreadableZip => "unreadable_zip", Unsupported, "Unreadable ZIP";
        UnreadableXml => "unreadable_xml", Unsupported, "Unreadable XML";
        InvalidXmlText => "invalid_xml_text", Unsupported, "Invalid XML text";
        SkippedXmlDtd => "skipped_xml_dtd", Unsupported, "Skipped XML with DTD";
        SkippedSpecialFile => "skipped_special_file", Unsupported, "Skipped link or special file";
        InvalidArchiveText => "invalid_archive_text", Unsupported, "Invalid archive text";
        InvalidJson => "invalid_json", Unsupported, "Invalid JSON or non-string selection";
        InvalidCsv => "invalid_csv", Unsupported, "Invalid CSV";
        // Source changed
        SourceChanged => "source_changed", SourceChanged, "Source changed. Scan again.";
        // External tool
        LocalParserUnavailable => "local_parser_unavailable", ExternalTool, "Local parser unavailable";
        ParserFailed => "parser_failed", ExternalTool, "Parser failed or content inaccessible";
        ParserTimeout => "parser_timeout", ExternalTool, "Parser timeout";
        InvalidOcrOutput => "invalid_ocr_output", ExternalTool, "Invalid or excessive OCR output";
        InvalidOcrLocation => "invalid_ocr_location", ExternalTool, "Invalid OCR location";
        InvalidOcrWord => "invalid_ocr_word", ExternalTool, "Invalid OCR word";
        InvalidOcrBox => "invalid_ocr_box", ExternalTool, "Invalid OCR box";
        InvalidCoordinate => "invalid_coordinate", ExternalTool, "Invalid coordinate";
        InvalidMetadata => "invalid_metadata", ExternalTool, "Invalid metadata";
        InvalidGitleaksOutput => "invalid_gitleaks_output", ExternalTool, "Invalid Gitleaks output";
        InvalidGitleaksLine => "invalid_gitleaks_line", ExternalTool, "Invalid Gitleaks line";
        InvalidGitleaksSpan => "invalid_gitleaks_span", ExternalTool, "Invalid Gitleaks span";
        UnmappedGitleaksResult => "unmapped_gitleaks_result", ExternalTool, "Unmapped Gitleaks result";
        GitleaksPath => "gitleaks_path", ExternalTool, "Gitleaks requires an absolute executable path";
        GitleaksScanFailed => "gitleaks_scan_failed", ExternalTool, "Partial · Gitleaks scan failed";
        // Cancelled
        Cancelled => "cancelled", Cancelled, "Cancelled";
        ReportCancelled => "report_cancelled", Cancelled, "Report cancelled";
        // Internal
        Unavailable => "unavailable", Internal, "Unavailable";
        Inaccessible => "inaccessible", Internal, "Inaccessible";
        ReadFailed => "read_failed", Internal, "Read failed";
        ArchiveReadFailed => "archive_read_failed", Internal, "Archive read failed";
        DecodeFailed => "decode_failed", Internal, "Decode failed";
        EncodeFailed => "encode_failed", Internal, "Encode failed";
        EncodingError => "encoding_error", Internal, "Encoding error";
        TempUnavailable => "temp_unavailable", Internal, "Temporary storage unavailable";
        TempWriteFailed => "temp_write_failed", Internal, "Temporary write failed";
        TempCopyFailed => "temp_copy_failed", Internal, "Cannot create temporary copy";
        WriteCopyFailed => "write_copy_failed", Internal, "Cannot write copy";
        PublishFailed => "publish_failed", Internal, "Cannot publish copy";
        WriteFailed => "write_failed", Internal, "Write failed";
        ReopenFailed => "reopen_failed", Internal, "Unable to reopen text";
        ParserStorage => "parser_storage", Internal, "Parser storage error";
        ParserOutputFailed => "parser_output_failed", Internal, "Parser output failed";
        GitleaksDirUnavailable => "gitleaks_dir_unavailable", Internal, "Gitleaks working directory unavailable";
        PixelVerificationFailed => "pixel_verification_failed", Internal, "Pixel verification failed";
        RegionVerificationFailed => "region_verification_failed", Internal, "Region verification failed";
        MetadataStillDetected => "metadata_still_detected", Internal, "Metadata still detected";
        SelectedValueStillDetected => "selected_value_still_detected", Internal, "Selected value still detected. Review repeated occurrences.";
        SelectedTextStillPresent => "selected_text_still_present", Internal, "Selected text still present. Check repeated values.";
        JsonStructureChanged => "json_structure_changed", Internal, "JSON keys or structure changed";
        CsvStructureChanged => "csv_structure_changed", Internal, "CSV structure changed";
        ReportFailed => "report_failed", Internal, "Report failed";
        ReportStorageUnavailable => "report_storage_unavailable", Internal, "Report storage unavailable";
        ReportWriteFailed => "report_write_failed", Internal, "Report write failed";
        SessionError => "session_error", Internal, "Session error";
        Busy => "busy", Internal, "Busy";
        ScanFailed => "scan_failed", Internal, "Scan failed";
        ExportFailed => "export_failed", Internal, "Export failed";
        PreferencesWrite => "preferences_write", Internal, "Preferences could not be saved";
    }
}

// Default limit values. With these, limit messages keep their former wording.
const DEFAULT: ScanLimits = ScanLimits::CEILING;

/// Ceiling of a limit field, by its camelCase name.
fn ceiling(field: &str) -> Option<u64> {
    ScanLimits::CEILING.get(field)
}

/// Decimal size: whole GB or MB when the value divides evenly, else bytes.
fn size(n: u64) -> String {
    if n > 0 && n.is_multiple_of(1_000_000_000) {
        format!("{} GB", n / 1_000_000_000)
    } else if n > 0 && n.is_multiple_of(1_000_000) {
        format!("{} MB", n / 1_000_000)
    } else {
        format!("{n} bytes")
    }
}

impl Error {
    /// Human-readable message. Never contains paths, contents or values.
    pub fn message(&self) -> String {
        if let Some(text) = self.fixed_message() {
            return text.to_string();
        }
        match *self {
            Error::InvalidLimit { field } => match ceiling(field) {
                Some(max) => format!("Invalid limit: {field} must be between 1 and {max}"),
                None => format!("Invalid limit: {field}"),
            },
            Error::FileTooLarge { limit } => format!("Over {}", size(limit)),
            Error::ImageTooLarge { limit } => {
                if limit > 0 && limit % 1_000_000 == 0 {
                    format!("Over {} MP", limit / 1_000_000)
                } else {
                    format!("Over {limit} pixels")
                }
            }
            Error::FileLimit { limit } if limit == DEFAULT.max_files => "File limit".into(),
            Error::FileLimit { limit } => format!("File limit ({limit} files)"),
            Error::BatchTooLarge { limit } => format!("Batch over {}", size(limit)),
            Error::ArchiveDepth { limit } if limit == DEFAULT.max_archive_depth => {
                "Archive depth limit".into()
            }
            Error::ArchiveDepth { limit } => format!("Archive depth limit ({limit})"),
            Error::ArchiveExpansion { limit } if limit == DEFAULT.max_archive_expanded => {
                "Archive expansion limit".into()
            }
            Error::ArchiveExpansion { limit } => {
                format!("Archive expansion limit ({})", size(limit))
            }
            _ => unreachable!("unit variants have a fixed message"),
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for Error {}

impl Serialize for Error {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("Error", 3)?;
        s.serialize_field("code", self.code())?;
        s.serialize_field("class", &self.class())?;
        s.serialize_field("message", &self.message())?;
        s.end()
    }
}

/// Serializes an optional error as its message, for fields shown as text.
pub(crate) fn serialize_message<S: Serializer>(
    error: &Option<Error>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    match error {
        Some(e) => serializer.serialize_some(&e.message()),
        None => serializer.serialize_none(),
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Why an inspected file was only partly covered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Partial {
    Archive,
    PdfTextLayer,
    FindingLimit { limit: usize },
    RawText,
    ExtensionMismatch,
    OcrMetadata,
    MetadataUnavailable,
}

impl Partial {
    pub fn code(&self) -> &'static str {
        match self {
            Partial::Archive => "archive",
            Partial::PdfTextLayer => "pdf_text_layer",
            Partial::FindingLimit { .. } => "finding_limit",
            Partial::RawText => "raw_text",
            Partial::ExtensionMismatch => "extension_mismatch",
            Partial::OcrMetadata => "ocr_metadata",
            Partial::MetadataUnavailable => "metadata_unavailable",
        }
    }
    fn text(&self) -> String {
        match *self {
            Partial::Archive => "Partial · archive text and XML only".into(),
            Partial::PdfTextLayer => "Partial · PDF text layer only".into(),
            Partial::FindingLimit { limit } if limit == DEFAULT.max_findings => {
                "Partial · finding limit".into()
            }
            Partial::FindingLimit { limit } => format!("Partial · finding limit ({limit})"),
            Partial::RawText => "Partial · raw text only".into(),
            Partial::ExtensionMismatch => "Partial · extension mismatch".into(),
            Partial::OcrMetadata => "Partial · English OCR + metadata".into(),
            Partial::MetadataUnavailable => "Partial · metadata unavailable".into(),
        }
    }
}

/// Outcome of inspecting one file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Status {
    Inspected,
    Partial(Partial),
    Failed(Error),
}

impl Default for Status {
    /// A file that was never reached is reported as inaccessible, never as inspected.
    fn default() -> Self {
        Status::Failed(Error::Inaccessible)
    }
}

impl Status {
    /// Legacy status text shown in the UI and in reports.
    pub fn text(&self) -> String {
        match self {
            Status::Inspected => "Inspected".into(),
            Status::Partial(p) => p.text(),
            Status::Failed(e) => e.message(),
        }
    }
    /// `inspected`, `partial` or `failed`.
    pub fn state(&self) -> &'static str {
        match self {
            Status::Inspected => "inspected",
            Status::Partial(_) => "partial",
            Status::Failed(_) => "failed",
        }
    }
    pub fn code(&self) -> &'static str {
        match self {
            Status::Inspected => "inspected",
            Status::Partial(p) => p.code(),
            Status::Failed(e) => e.code(),
        }
    }
}

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text())
    }
}

/// Serializes as the legacy status text.
impl Serialize for Status {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.text())
    }
}

/// Machine-readable form of a [`Status`]: `{state, code, class?}`.
struct Outcome<'a>(&'a Status);

impl Serialize for Outcome<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let class = match self.0 {
            Status::Failed(e) => Some(e.class()),
            _ => None,
        };
        let mut s = serializer.serialize_struct("Outcome", 2 + usize::from(class.is_some()))?;
        s.serialize_field("state", self.0.state())?;
        s.serialize_field("code", self.0.code())?;
        match class {
            Some(c) => s.serialize_field("class", &c)?,
            None => s.skip_field("class")?,
        }
        s.end()
    }
}

/// Serializes a status as the two entry fields `status` (text) and `outcome`.
/// Used with `#[serde(flatten)]` on `Entry.status`.
pub(crate) fn serialize_status<S: Serializer>(
    status: &Status,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap;
    let mut m = serializer.serialize_map(Some(2))?;
    m.serialize_entry("status", status)?;
    m.serialize_entry("outcome", &Outcome(status))?;
    m.end()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn default_limit_messages_keep_former_text() {
        assert_eq!(
            Error::FileTooLarge { limit: 100_000_000 }.message(),
            "Over 100 MB"
        );
        assert_eq!(
            Error::ImageTooLarge { limit: 50_000_000 }.message(),
            "Over 50 MP"
        );
        assert_eq!(Error::FileLimit { limit: 10_000 }.message(), "File limit");
        assert_eq!(
            Error::BatchTooLarge {
                limit: 1_000_000_000
            }
            .message(),
            "Batch over 1 GB"
        );
        assert_eq!(
            Error::ArchiveDepth { limit: 3 }.message(),
            "Archive depth limit"
        );
        assert_eq!(
            Error::ArchiveExpansion { limit: 500_000_000 }.message(),
            "Archive expansion limit"
        );
        assert_eq!(
            Error::InvalidLimit { field: "maxFiles" }.message(),
            "Invalid limit: maxFiles must be between 1 and 10000"
        );
        assert_eq!(Error::Cancelled.message(), "Cancelled");
        assert_eq!(Error::ParserTimeout.message(), "Parser timeout");
    }
    #[test]
    fn serializes_code_class_message() {
        let json = serde_json::to_value(Error::FileTooLarge { limit: 50_000_000 }).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"code": "file_too_large", "class": "limit", "message": "Over 50 MB"})
        );
    }
    #[test]
    fn codes_are_unique() {
        let mut codes: Vec<_> = Error::UNIT.iter().map(Error::code).collect();
        codes.extend([
            "invalid_limit",
            "file_too_large",
            "image_too_large",
            "file_limit",
            "batch_too_large",
            "archive_depth",
            "archive_expansion",
        ]);
        let n = codes.len();
        codes.sort();
        codes.dedup();
        assert_eq!(codes.len(), n);
    }
}
