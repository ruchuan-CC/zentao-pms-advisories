# ZTA-2026-002 — ZenTao PMS Arbitrary Whitelist Deletion (personnel.unbindWhitelist)

| | |
|---|---|
| **Product** | ZenTao Project Management System (open source) |
| **Vendor** | Easycorp / Qingdao Easysoft |
| **Affected versions** | 22.0 through 22.7 (verified on 22.7) |
| **Component** | `module/personnel/control.php` → `unbindWhitelist()` |
| **Class** | Missing Authorization (CWE-862), IDOR (CWE-639) |
| **CVSS 3.1** | `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N` = **6.5 Medium** |
| **CNVD** | CNVD-C-2026-1094628 |

## Summary

`personnel::unbindWhitelist` (`/index.php?m=personnel&f=unbindWhitelist&id=N`) is registered in `logonMethods` — **reachable by any authenticated user with zero privileges** — and performs **no authorization check at all**. It accepts `id` (the auto-increment primary key of `zt_acl`) and deletes the whitelist entry directly. Deleting a product whitelist cascades to the parent program; deleting a sprint whitelist cascades to the parent project.

By enumerating sequential IDs, any low-privilege attacker can wipe **all whitelist entries site-wide**, mass-locking legitimate users out of private products/projects/executions — an integrity and availability attack against the access-control system itself. The attack touches no business data, making it stealthy.

## Proof of Concept

```
# SETUP: admin creates a whitelist entry for an acl=private product
# zt_acl: id=1 account=admin objectType=product objectID=1

# ATTACK: zero-privilege account (no rows in zt_usergroup) deletes it:
POST /index.php?m=personnel&f=unbindwhitelist&id=1
Referer: http://TARGET/index.php
→ response: <script>window.alert('保存成功')</script>

# AFTER: zt_acl row gone (database verified)
```

Note: ZenTao's router enforces same-origin Referer checks on POST requests (`framework/base/router.class.php`), so the PoC requires an in-site Referer — trivially satisfied in a real browser session and irrelevant to the missing authorization itself.

## Fix Recommendation

Add object-ownership/permission validation in `unbindWhitelist()` (only object owners or admins may unbind), and remove the method from `logonMethods`.

## Credit

WhiteSRC — 2026-12-01
