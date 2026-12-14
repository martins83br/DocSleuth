# DocSleuth

> **PDF Forensics & Threat Intelligence Workbench**  
> *Every document leaves evidence.*

DocSleuth is a local-first PDF forensic analysis workbench designed to help security professionals, investigators, students, and researchers inspect the internal structure, metadata, provenance, security characteristics, and potential threat indicators contained within PDF documents.

It combines multiple forensic analysis engines into a single browser-based interface while keeping document analysis on the local machine.

> **Security principle:** DocSleuth performs static analysis. It does not intentionally execute JavaScript, embedded files, or other active content discovered inside a PDF.

---

## Overview

A PDF can contain significantly more information than what is visible when the document is opened.

Depending on how a document was created and modified, it may contain:

- document metadata and timestamps
- software and producer information
- incremental revisions
- previous object definitions
- embedded files
- external URLs
- email addresses
- IP addresses and hostnames
- JavaScript actions
- automatic document actions
- digital-signature structures
- hidden or unusual content
- PDF object relationships
- raw forensic artifacts

DocSleuth collects these artifacts and presents them through a structured forensic interface.

The objective is **not** to automatically label a document as legitimate, forged, or malicious. Instead, DocSleuth exposes evidence that can support a human forensic investigation.

---

## Features

### PDF Forensic Analysis

Inspect core PDF characteristics including:

- PDF version
- page count
- document structure
- object inventory
- streams
- annotations
- forms
- attachments
- signatures
- raw strings
- hexadecimal data

### Metadata Intelligence

Analyze declared and recovered document metadata including:

- Title
- Author
- Subject
- Creator
- Producer
- Creation date
- Modification date
- XMP metadata
- generation-software indicators
- possible operating-system and browser traces

DocSleuth distinguishes declared metadata from forensic inference whenever possible.

### Creation Intelligence

DocSleuth analyzes generation fingerprints and metadata for traces associated with environments such as:

- Chromium / Chrome
- Skia/PDF
- Adobe software
- Microsoft Word
- LibreOffice
- Quartz
- Ghostscript
- WebKit-based environments
- Windows
- macOS
- Linux

These are forensic indicators and should not be interpreted as definitive proof of the computer or person that created a document.

### Deep Metadata Analysis

Additional forensic inspection includes:

- PDF Info dictionary
- XMP data
- embedded-image metadata
- EXIF information
- GPS metadata when present
- email artifacts
- Windows paths
- Unix/macOS paths
- origin-related traces

---

## Authenticity & Provenance

DocSleuth correlates multiple evidence sources to assist provenance analysis.

The engine evaluates:

- creation metadata
- revision evidence
- PDF security characteristics
- signature structures
- timestamps
- generation fingerprints
- Content Credentials / C2PA markers

Instead of declaring a document simply **AUTHENTIC** or **FAKE**, DocSleuth presents evidence using observations such as:

- Consistent
- Review
- Inconsistent
- Unknown

C2PA support currently identifies relevant markers and does not represent complete cryptographic manifest validation.

---

## Threat Intelligence

DocSleuth extracts security-relevant artifacts directly from PDF data.

Supported artifacts include:

- URLs
- domains
- email addresses
- IPv4 addresses
- IPv6 addresses
- hostnames
- Windows paths
- UNC paths
- Unix paths

Network artifacts can be classified as:

- Public
- Private
- Loopback
- Link-local
- Multicast
- Reserved
- Unspecified
- Special

The engine can also highlight suspicious URL characteristics such as IP-literal URLs, punycode, and unusual user-information syntax.

### Local-Only Reputation Mode

DocSleuth does not automatically submit extracted indicators to external reputation services.

This helps prevent potentially sensitive document artifacts from being disclosed to third parties.

> An IP address, hostname, path, or domain embedded inside a PDF does not automatically identify the computer that created the document.

---

## PDF Security Analysis

DocSleuth inspects PDF security structures including:

- encryption
- permission flags
- modification restrictions
- password-related state
- signature structures
- ByteRange indicators

Document-level PDF restrictions should not be confused with operating-system filesystem permissions.

---

## Content Intelligence

The Content Intelligence engine evaluates characteristics such as:

- digitally generated documents
- scanned or image-based documents
- mixed documents
- text presence
- image presence
- font markers
- forms
- XFA
- JavaScript
- OpenAction
- Additional Actions
- Launch actions
- embedded files
- optional content
- hidden-content heuristics

These detections are forensic indicators and may require manual validation.

---

## Revision Intelligence

PDF documents can use incremental updates, where new information is appended instead of rewriting the entire file.

DocSleuth examines artifacts including:

- `%%EOF` markers
- `startxref`
- `/Prev`
- repeated object definitions
- revision candidates
- structural changes

These artifacts can help identify evidence associated with previous document states.

> Raw structural markers alone are not considered proof of tampering.

---

## Object Graph Forensics

DocSleuth reconstructs relationships between physical PDF objects.

The Object Graph engine provides:

- object relationship analysis
- outgoing references
- reachable objects
- root references
- stream identification
- risk-bearing objects
- physical byte offsets
- object previews
- evidence inspection

Example relationship:

```text
Catalog
   |
   +-- Pages
   |
   +-- OpenAction
          |
          +-- JavaScript
```

The Evidence Inspector allows individual PDF objects to be selected and examined in greater detail.

---

## Structural Anomaly Engine

The structural analysis engine identifies conditions that may warrant deeper investigation, including:

- unresolved object references
- repeated object definitions
- orphan candidates
- JavaScript-bearing objects
- Launch actions
- embedded-file structures
- unusual object relationships
- multiple EOF markers
- multiple `startxref` markers
- revision-related structures

These findings are forensic review candidates.

They are **not automatically evidence of malicious activity or document manipulation**.

---

## Evidence & Hex Inspection

DocSleuth provides lower-level evidence for investigators who need to inspect the physical PDF.

Available evidence can include:

- byte offsets
- PDF object previews
- raw strings
- hexadecimal inspection
- structural regions
- forensic evidence references

This helps connect high-level findings with underlying document bytes.

---

## File Hashing

DocSleuth calculates hashes that can be used to identify and verify the analyzed file.

Modern cryptographic hashes such as SHA-256 should be preferred for integrity verification.

Legacy hashes such as MD5 and SHA-1, when provided, are intended for forensic compatibility rather than modern security use.

---

## Privacy & Security

DocSleuth follows a **local-first** design.

By default:

- analysis occurs locally
- the application runs on localhost
- documents are not intentionally uploaded to third-party analysis services
- unknown embedded content is not intentionally executed
- extracted indicators are not automatically submitted to reputation services
- static analysis is preferred
- temporary processing remains local

This architecture is particularly useful when investigating confidential or sensitive documents.

---

## Supported Format

DocSleuth currently supports:

```text
PDF (.pdf)
```

Maximum file size:

```text
50 MB
```

DocSleuth is currently focused exclusively on PDF forensics.

---

## Analysis Interface

The current interface includes:

```text
Overview
Metadata
Security
Authenticity
Threat Intel
History
Structure
Objects
Object Graph
Links
Evidence
Hex Inspector
Hashes
```

The interface is designed to present high-level findings first while keeping deeper technical evidence available for forensic review.

---

## Architecture

```text
                       PDF Document
                            |
                            v
                     File Validation
                            |
                            v
                       PDF Analyzer
                            |
              +-------------+-------------+
              |                           |
              v                           v
         Core Analysis               Investigation
              |                           |
              +-------------+-------------+
                            |
                            v
                  Intelligence Engines
                            |
             +--------------+--------------+
             |              |              |
             v              v              v
         Metadata      Authenticity    Threat Intel
             |              |              |
             +--------------+--------------+
                            |
                            v
                  Revision Intelligence
                            |
                            v
                      Object Graph
                            |
                            v
                 Structural Anomalies
                            |
                            v
                     Web Interface
```

---

## Technology Stack

DocSleuth is built primarily with:

- Python
- FastAPI
- Uvicorn
- PyPDF
- PyMuPDF
- Pydantic
- Pillow
- YARA Python
- oletools
- HTML
- CSS
- JavaScript

Development and testing:

- pytest
- Ruff

---

## Requirements

Recommended environment:

- Python 3.12 or newer
- macOS, Linux, or Windows
- modern web browser

Python dependencies are listed in:

```text
requirements.txt
```

---

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/martins83br/DocSleuth.git
cd DocSleuth
```

### 2. Create a virtual environment

#### macOS / Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
```

#### Windows PowerShell

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
```

### 3. Upgrade pip

```bash
python -m pip install --upgrade pip
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

---

## Running DocSleuth

Start the local application:

```bash
uvicorn app.main:app --reload
```

Then open:

```text
http://127.0.0.1:8000
```

Upload a PDF to begin the forensic analysis.

---

## Testing

Run the automated test suite:

```bash
python -m pytest -q
```

Current development baseline:

```text
18 tests passing
```

Run Ruff:

```bash
ruff check .
```

---

## Investigation Workflow

A typical DocSleuth investigation can follow this sequence:

```text
Upload PDF
    |
    v
Overview
    |
    v
Metadata
    |
    v
Security
    |
    v
Authenticity & Provenance
    |
    v
Threat Intelligence
    |
    v
Revision History
    |
    v
PDF Objects
    |
    v
Object Graph
    |
    v
Evidence / Hex Inspection
    |
    v
File Hashes
```

---

## Forensic Interpretation

DocSleuth is designed to assist an investigation, not replace forensic judgment.

Several PDF characteristics can have legitimate explanations.

For example:

- repeated objects may result from incremental updates
- multiple EOF markers may be normal
- JavaScript can be used by legitimate interactive PDFs
- private IP addresses may simply appear in document content
- URLs can be part of normal document content
- removed metadata does not prove malicious manipulation
- signature structures do not automatically mean a signature has been cryptographically validated
- orphan candidates can result from parser limitations, object streams, or revision structures

Findings should always be interpreted in context.

---

## Current Limitations

Current limitations include:

- PDF-only public analysis
- static analysis
- no intentional execution of embedded content
- no automatic external threat-reputation lookup
- C2PA marker detection without complete cryptographic validation
- signature-structure detection without guaranteed full cryptographic verification
- heuristic revision reconstruction
- Object Graph reachability can be affected by object streams, damaged cross-reference structures, or incremental revisions
- forensic findings require investigator interpretation

---

## Roadmap

Potential future development includes:

- Revision Time Machine
- deeper revision reconstruction
- metadata resurrection
- IOC provenance mapping
- post-signature change analysis
- enhanced digital-signature validation
- object-to-revision correlation
- stream entropy analysis
- embedded payload investigation
- visual page forensics
- deeper C2PA validation

---

## Responsible Use

DocSleuth is intended for:

- cybersecurity education
- defensive security research
- document forensics
- incident response
- malware-analysis support
- authorized investigations

Only analyze documents you are legally authorized to inspect.

---

## Disclaimer

DocSleuth provides forensic observations based on static document analysis.

Results may contain false positives, incomplete interpretations, or artifacts caused by normal PDF generation and editing workflows.

A finding should not be treated as definitive proof of malicious activity, document forgery, authorship, origin, or tampering without additional supporting evidence.

---

## Author

**Diniz Rodrigues Martins**

Cybersecurity & Cloud Technology

GitHub: **martins83br**

---

## Project Status

**Active Development**

Current focus:

- PDF Forensics
- Threat Intelligence
- Authenticity & Provenance
- Revision Intelligence
- Object Graph Analysis
- Structural Anomaly Detection

---

## License

This project is licensed under the **MIT License**.

See the `LICENSE` file for details.

## macOS Build Troubleshooting

When installing yara-python from source on macOS,
use OpenSSL 3 if compilation fails with OpenSSL
header compatibility errors.

```sh
brew install openssl@3

OPENSSL3="$(brew --prefix openssl@3)"

export CPPFLAGS="-I$OPENSSL3/include"
export CFLAGS="-I$OPENSSL3/include"
export LDFLAGS="-L$OPENSSL3/lib"
export PKG_CONFIG_PATH="$OPENSSL3/lib/pkgconfig"

python -m pip install -r requirements.txt
```

Validated on Apple Silicon with Python 3.14
and yara-python 4.5.4.
