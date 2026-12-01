# ZTA-2026-005 — ZenTao PMS Artifact Library Object-Level Authorization Missing (artifact.downloadArtifact / ajaxGetFolders)

| | |
|---|---|
| **Product** | ZenTao Project Management System (open source) |
| **Vendor** | Easycorp / Qingdao Easysoft |
| **Affected versions** | 22.7 (artifact/gitfox integration introduced in 22.x) |
| **Component** | `module/artifact/control.php` → `downloadArtifact()`, `ajaxGetFolders()`, `ajaxGetDirParentItems()` |
| **Class** | Missing Authorization (CWE-862), IDOR (CWE-639) |
| **CVSS 3.1** | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` = **6.5 Medium** (real-world impact can reach Critical when artifact libraries store release packages / signing keys) |
| **CNVD** | CNVD-C-2026-1097071 |

## Summary

The artifact module (gitfox integration, new in 22.x) registers `artifact.view/downloadartifact/history/moveartifact/copycmd` in `config/privilege.php` **logonMethods** — any authenticated account, regardless of role or group privileges, reaches these methods directly. Inside, object-level authorization is missing or misplaced:

1. **Split-object IDOR in `downloadArtifact`**: the method validates access to the space of the URL-supplied `artifactLibID`, but then downloads the asset selected by an independent `assetID` parameter — **without checking that the asset belongs to the given library**. An attacker who can access *any* artifact library (e.g. in an `acl=open` devops space, visible to all users) uses it as a "validation ticket" and downloads arbitrary assets from private libraries by enumerating sequential asset IDs.

2. **Zero-authorization tree enumeration**: `ajaxGetFolders` / `ajaxGetDirParentItems` fetch the library by attacker-controlled ID and directly return its directory tree JSON — **no authorization branch exists anywhere in the call path**. They are reachable through `ajaxDependencies` inheritance (`artifact.ajaxgetfolders → artifact.view`).

## Architectural context (why nothing downstream saves it)

The artifact data plane is the separate **GitFox** service. Its open-source server code (`github.com/easysoft/gitfox-server`, `pkg/auth/authn/easy.go`) authenticates zentao-channeled requests with a shared service key (`md5(app+operator+key)`) and — critically — **grants `isAdmin=true` to every request with `App: zentao`**. GitFox performs no object-level authorization for zentao-channeled traffic by design; all authorization is expected to happen in the ZenTao PHP layer. Missing checks there are therefore unconditionally exploitable.

## Proof of Concept (end-to-end, verified with official `hub.zentao.net/app/gitfox-community:4.3` + `easysoft/zentao:22.7`)

```
# SCENE (built by admin through real HTTP operations):
#  - private devops space (id=2, acl=private) + artifact library libID=3 ("机密制品库")
#  - admin uploads payment-signing-key.pem → assetID=4
#  - open devops space (id=1, acl=open) + library libID=4
#  - attacker: standard dev-role account, zero membership in space 2

# ATTACK 1 — byte-level theft via split-object IDOR
GET /index.php?m=artifact&f=downloadArtifact&assetID=4&artifactLibID=4
→ HTTP 200, Content-Disposition: attachment; filename="payment-signing-key.pem"
→ 155 bytes: full file content of the private artifact

# CONTROL — same assetID with its correct owning library libID=3
GET /index.php?m=artifact&f=downloadArtifact&assetID=4&artifactLibID=3
→ "您没有访问权限" (access denied alert) — the check exists but validates the wrong object

# ATTACK 2 — private library tree enumeration with zero checks
GET /index.php?m=artifact&f=ajaxGetFolders&artifactLibID=3
→ HTTP 200 JSON: full directory tree of the private library

# CONTROL — attacker opening the same library in the normal UI is denied
```

## Impact

Build artifacts, release packages, signing keys, certificates and any other files stored in private artifact libraries can be bulk-exfiltrated by any authenticated user through sequential asset ID enumeration. Artifact libraries typically hold production deliverables, making the practical impact severe.

## Fix Recommendation

1. In `downloadArtifact`, verify `asset.artifactLibID == artifactLibID` before serving.
2. Add `checkAccess($artifactLib->spaceID, $artifactLib->repoID)` to `ajaxGetFolders`/`ajaxGetDirParentItems`/`copyCMD`.
3. Remove `artifact.*` entries from logonMethods and enforce the group privilege matrix.
4. GitFox should not unconditionally trust zentao-channeled requests — the `Operator` header is only as trustworthy as the weakest PHP-layer check.

## Credit

WhiteSRC — 2026-12-01
