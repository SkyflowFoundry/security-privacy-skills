# V5: File Handling — Full Requirements

## Documentation Requirements

Document the file handling strategy, including:
- Allowed file types and maximum sizes per upload endpoint
- File storage location and access control model
- Antivirus/malware scanning integration

## Requirements

### V5.1 — File Upload Validation

| ID | Level | Requirement |
|----|-------|------------|
| V5.1.1 | L1 | File type is validated by content inspection (magic bytes), not just extension or Content-Type header |
| V5.1.2 | L1 | Maximum file size limits are enforced per endpoint |
| V5.1.3 | L1 | Uploaded filenames are sanitized or replaced with generated names |
| V5.1.4 | L2 | Antivirus/malware scanning is applied to uploaded files |
| V5.1.5 | L2 | Double extension files (file.php.jpg) are blocked |
| V5.1.6 | L3 | File metadata is stripped before storage (EXIF, document properties) |

### V5.2 — File Storage

| ID | Level | Requirement |
|----|-------|------------|
| V5.2.1 | L1 | Uploaded files are stored outside the web root |
| V5.2.2 | L1 | File paths are constructed server-side — user input never directly controls paths |
| V5.2.3 | L1 | Path traversal characters (../, ..\) are blocked |
| V5.2.4 | L2 | Symlinks are not followed when serving files |
| V5.2.5 | L2 | Files are served via a separate download endpoint with access control |

### V5.3 — File Serving

| ID | Level | Requirement |
|----|-------|------------|
| V5.3.1 | L1 | Files are served with Content-Disposition: attachment for downloads |
| V5.3.2 | L1 | Content-Type is set correctly based on file content, not user input |
| V5.3.3 | L2 | X-Content-Type-Options: nosniff is set on file responses |

## Verification Methods

- Upload files with mismatched extension/content (e.g., PHP script named .jpg)
- Test path traversal payloads in file download endpoints
- Verify file storage location is outside web root
- Test file size limits with oversized uploads
