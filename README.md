# Browser Forensic Investigation

Computer Forensics coursework (CSCS 403), November 2026.

**Case:** a departing employee is suspected of uploading company files to personal cloud storage.
The task was to examine a Windows disk image and say what the browser evidence does and does not show.

## What I did
- Verified the E01 disk image with SHA-256 before and after the analysis
- Examined it in **Autopsy 4.23.1** and exported the Firefox databases
- Queried history, cookies and downloads with SQL, and checked the copies with a read-only Python script
- Screened 10 cloud-storage services across the history and cookie records

## Findings
- 94 history visits to 82 URLs, and 60 cookies across 21 domains
- 0 matches for the 10 cloud services and 0 download records
- No evidence on this image supports the alleged upload

## Files
| File | Contents |
|---|---|
| [report/](report/) | Full investigation report |
| [analysis/recovery_check.py](analysis/recovery_check.py) | Read-only check of the exported databases |
| [analysis/](analysis/) | History and cookie results, hash verification |

The disk image is the public **nps-2009-domexusers** image from Digital Corpora and is not stored here.
