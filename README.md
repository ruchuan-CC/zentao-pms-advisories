# ZenTao PMS Security Advisories — Missing Authorization Series

Independent security research on **ZenTao Project Management System** (open source edition, by Easycorp / Qingdao Easysoft).

This repository discloses a series of **missing object-level authorization** vulnerabilities (CWE-862 / CWE-639) affecting ZenTao PMS. All issues were verified against the official `easysoft/zentao:22.7` docker image on a local test instance.

| # | Advisory | Component | CNVD | CVSS 3.1 |
|---|---|---|---|---|
| 1 | [ZTA-2026-001](ZTA-2026-001-file-read-acl-bypass.md) | `file.read` — arbitrary attachment read via enumeration | CNVD-C-2026-1093908 | 6.5 |
| 2 | [ZTA-2026-002](ZTA-2026-002-unbindwhitelist-idor.md) | `personnel.unbindWhitelist` — arbitrary whitelist deletion | CNVD-C-2026-1094628 | 6.5 |
| 3 | [ZTA-2026-003](ZTA-2026-003-action-comment-idor.md) | `action.comment` — cross-object comment injection | CNVD-C-2026-1094896 | 4.3 |
| 4 | [ZTA-2026-004](ZTA-2026-004-action-undelete-idor.md) | `action.undelete` — arbitrary restore of deleted objects | CNVD-C-2026-1095017 | 6.5 |
| 5 | [ZTA-2026-005](ZTA-2026-005-artifact-download-idor.md) | `artifact.downloadArtifact` — artifact library split-object IDOR + zero-ACL tree enumeration | CNVD-C-2026-1097071 | 6.5 |
| 6 | [ZTA-2026-006](ZTA-2026-006-tree-write-idor.md) | `tree.delete/edit` — arbitrary tree node deletion/tampering | CNVD-C-2026-1097079 | 8.1 |

## Common Root Cause

All vulnerabilities share one defect pattern: **business methods lack object-level authorization checks**. The ZenTao framework controls *feature-level* access (whether a role may use a function at all) but widespread *object-level* checks (whether the caller may touch this specific object) are missing, while object IDs are sequential integers that are trivially enumerable.

## Disclosure Timeline

- **2026-12-01** — Vulnerabilities verified on ZenTao 22.7 (latest open-source release)
- **2026-12-01** — All four issues reported to CNVD (IDs listed above)
- **2026-12-01** — Vendor notified via `chunsheng@easycorp.ltd` (CC `co@zentao.net`) per SECURITY.md
- **2026-12-01** — CVE requests submitted via VulDB CNA

## Credit

Discovered and reported by **WhiteSRC**.
