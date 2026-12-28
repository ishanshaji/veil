//! Messages and status text keep their former wording (requirements 4.2, 4.9),
//! and cancellation is reported as `Error::Cancelled` (requirement 4.7).
use std::sync::atomic::AtomicBool;
use veil_core::{Error, Partial, ScanLimits, Session, Status};

/// Every former error literal, paired with the variant that replaced it.
/// "Cancelled or parser timeout" was split into `Cancelled` and `ParserTimeout`.
const FORMER: &[(Error, &str)] = &[
    // Payload variants at their default limits.
    (Error::FileTooLarge { limit: 100_000_000 }, "Over 100 MB"),
    (Error::ImageTooLarge { limit: 50_000_000 }, "Over 50 MP"),
    (Error::FileLimit { limit: 10_000 }, "File limit"),
    (
        Error::BatchTooLarge {
            limit: 1_000_000_000,
        },
        "Batch over 1 GB",
    ),
    (Error::ArchiveDepth { limit: 3 }, "Archive depth limit"),
    (
        Error::ArchiveExpansion { limit: 500_000_000 },
        "Archive expansion limit",
    ),
    // Input
    (Error::UnknownPolicy, "Unknown policy"),
    (Error::UnknownFile, "Unknown file"),
    (Error::InvalidFinding, "Invalid finding"),
    (Error::InvalidRegion, "Invalid region"),
    (Error::SelectRegions, "Select 1–1000 regions"),
    (Error::SelectFindings, "Select findings"),
    (Error::DetectionOnly, "Detection only"),
    (Error::NoImage, "No image"),
    (Error::NoRegions, "No regions detected"),
    (Error::ChooseReportFormat, "Choose json, html, pdf or text"),
    (
        Error::ChooseNewReportFilename,
        "Choose a new report filename",
    ),
    (Error::LocalFilesOnly, "Local files only"),
    (Error::LocalFoldersOnly, "Local folders only"),
    (Error::ConfirmationFailed, "Confirmation failed"),
    (Error::NothingToRescan, "Nothing to rescan"),
    // Limit
    (
        Error::ArchiveEntryOrFindingLimit,
        "Archive entry or finding limit",
    ),
    (Error::OcrFindingLimit, "OCR finding limit"),
    (Error::OcrLineLimit, "OCR line limit"),
    (Error::GitleaksFindingLimit, "Gitleaks finding limit"),
    (Error::GitleaksLineLimit, "Gitleaks line limit"),
    (Error::ParserOutputLimit, "Parser output limit"),
    // Unsupported
    (Error::Unsupported, "Unsupported"),
    (Error::NotUtf8, "Not UTF-8"),
    (Error::ExtensionMismatch, "Extension mismatch"),
    (Error::InvalidImage, "Invalid image"),
    (Error::FormatError, "Format error"),
    (Error::OrientationError, "Orientation error"),
    (Error::UnreadableZip, "Unreadable ZIP"),
    (Error::UnreadableXml, "Unreadable XML"),
    (Error::InvalidXmlText, "Invalid XML text"),
    (Error::SkippedXmlDtd, "Skipped XML with DTD"),
    (Error::SkippedSpecialFile, "Skipped link or special file"),
    (Error::InvalidArchiveText, "Invalid archive text"),
    (Error::InvalidJson, "Invalid JSON or non-string selection"),
    (Error::InvalidCsv, "Invalid CSV"),
    // Source changed
    (Error::SourceChanged, "Source changed. Scan again."),
    // External tool
    (Error::LocalParserUnavailable, "Local parser unavailable"),
    (Error::ParserFailed, "Parser failed or content inaccessible"),
    (Error::ParserTimeout, "Parser timeout"),
    (Error::InvalidOcrOutput, "Invalid or excessive OCR output"),
    (Error::InvalidOcrLocation, "Invalid OCR location"),
    (Error::InvalidOcrWord, "Invalid OCR word"),
    (Error::InvalidOcrBox, "Invalid OCR box"),
    (Error::InvalidCoordinate, "Invalid coordinate"),
    (Error::InvalidMetadata, "Invalid metadata"),
    (Error::InvalidGitleaksOutput, "Invalid Gitleaks output"),
    (Error::InvalidGitleaksLine, "Invalid Gitleaks line"),
    (Error::InvalidGitleaksSpan, "Invalid Gitleaks span"),
    (Error::UnmappedGitleaksResult, "Unmapped Gitleaks result"),
    (
        Error::GitleaksPath,
        "Gitleaks requires an absolute executable path",
    ),
    (Error::GitleaksScanFailed, "Partial · Gitleaks scan failed"),
    // Cancelled
    (Error::Cancelled, "Cancelled"),
    (Error::ReportCancelled, "Report cancelled"),
    // Internal
    (Error::Unavailable, "Unavailable"),
    (Error::Inaccessible, "Inaccessible"),
    (Error::ReadFailed, "Read failed"),
    (Error::ArchiveReadFailed, "Archive read failed"),
    (Error::DecodeFailed, "Decode failed"),
    (Error::EncodeFailed, "Encode failed"),
    (Error::EncodingError, "Encoding error"),
    (Error::TempUnavailable, "Temporary storage unavailable"),
    (Error::TempWriteFailed, "Temporary write failed"),
    (Error::TempCopyFailed, "Cannot create temporary copy"),
    (Error::WriteCopyFailed, "Cannot write copy"),
    (Error::PublishFailed, "Cannot publish copy"),
    (Error::WriteFailed, "Write failed"),
    (Error::ReopenFailed, "Unable to reopen text"),
    (Error::ParserStorage, "Parser storage error"),
    (Error::ParserOutputFailed, "Parser output failed"),
    (
        Error::GitleaksDirUnavailable,
        "Gitleaks working directory unavailable",
    ),
    (Error::PixelVerificationFailed, "Pixel verification failed"),
    (
        Error::RegionVerificationFailed,
        "Region verification failed",
    ),
    (Error::MetadataStillDetected, "Metadata still detected"),
    (
        Error::SelectedValueStillDetected,
        "Selected value still detected. Review repeated occurrences.",
    ),
    (
        Error::SelectedTextStillPresent,
        "Selected text still present. Check repeated values.",
    ),
    (
        Error::JsonStructureChanged,
        "JSON keys or structure changed",
    ),
    (Error::CsvStructureChanged, "CSV structure changed"),
    (Error::ReportFailed, "Report failed"),
    (
        Error::ReportStorageUnavailable,
        "Report storage unavailable",
    ),
    (Error::ReportWriteFailed, "Report write failed"),
    (Error::SessionError, "Session error"),
    (Error::Busy, "Busy"),
    (Error::ScanFailed, "Scan failed"),
    (Error::ExportFailed, "Export failed"),
    // New in foundation-hardening: no former literal.
    (Error::PreferencesWrite, "Preferences could not be saved"),
];

#[test]
fn default_messages_equal_former_literals() {
    for (error, text) in FORMER {
        assert_eq!(error.message(), *text, "{error:?}");
        assert_eq!(error.to_string(), *text, "{error:?}");
    }
    // The table covers every unit variant, so a new variant needs a row here.
    for error in Error::UNIT {
        assert!(
            FORMER.iter().any(|(e, _)| e == error),
            "{error:?} missing from table"
        );
    }
}

#[test]
fn status_serializes_legacy_text() {
    let cases = [
        (Status::Inspected, "Inspected"),
        (
            Status::Partial(Partial::Archive),
            "Partial · archive text and XML only",
        ),
        (
            Status::Partial(Partial::PdfTextLayer),
            "Partial · PDF text layer only",
        ),
        (
            Status::Partial(Partial::FindingLimit { limit: 1000 }),
            "Partial · finding limit",
        ),
        (Status::Partial(Partial::RawText), "Partial · raw text only"),
        (
            Status::Partial(Partial::ExtensionMismatch),
            "Partial · extension mismatch",
        ),
        (
            Status::Partial(Partial::OcrMetadata),
            "Partial · English OCR + metadata",
        ),
        (
            Status::Partial(Partial::MetadataUnavailable),
            "Partial · metadata unavailable",
        ),
        (
            Status::Failed(Error::GitleaksScanFailed),
            "Partial · Gitleaks scan failed",
        ),
        (Status::Failed(Error::Inaccessible), "Inaccessible"),
        (Status::default(), "Inaccessible"),
    ];
    for (status, text) in cases {
        assert_eq!(serde_json::to_value(status).unwrap(), text, "{status:?}");
        assert_eq!(status.to_string(), text);
    }
}

#[test]
fn preset_cancel_stops_scan() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("a.txt");
    std::fs::write(&p, "a@example.org").unwrap();
    let s = Session::scan(
        vec![p],
        ScanLimits::default(),
        &AtomicBool::new(true),
        |_| {},
    )
    .unwrap();
    assert_eq!(s.stopped, Some(Error::Cancelled));
    assert!(s.files.is_empty());
    let json = serde_json::to_value(&s).unwrap();
    assert_eq!(json["stopped"], "Cancelled");
}
