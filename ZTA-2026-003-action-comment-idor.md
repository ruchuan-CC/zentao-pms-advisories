# ZTA-2026-003 — ZenTao PMS Cross-Object Comment Injection (action.comment)

| | |
|---|---|
| **Product** | ZenTao Project Management System (open source) |
| **Vendor** | Easycorp / Qingdao Easysoft |
| **Affected versions** | 22.0 through 22.7 (verified on 22.7) |
| **Component** | `module/action/control.php` → `comment()` |
| **Class** | Missing Authorization (CWE-862), IDOR (CWE-639) |
| **CVSS 3.1** | `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` = **4.3 Medium** |
| **CNVD** | CNVD-C-2026-1094896 |

## Summary

`action::comment` (`POST /index.php?m=action&f=comment&objectType=X&objectID=N`) enforces object-level ACL **only for `task` and `story`**. Every other object type — product, project, execution, bug, doc, testcase, feedback, release, user, caselib — accepts comments unconditionally.

Any standard-role account (dev/qa/pm all carry the comment privilege by default) can inject comments into private objects it cannot even view. Verified against 11/12 object types, while the same account is HTTP-302-denied when viewing the target object — a clean "can write but cannot read" IDOR.

Impact amplification:

- Comments support **file attachments** — attackers can deliver arbitrary files into restricted objects.
- Comments trigger **`@mention` notifications through the official system message channel**, pushing attacker-controlled content (phishing links, forged approvals, social engineering) to object members with system-endorsed credibility.

Comment content is filtered by HTMLPurifier (event attributes such as `onerror` are stripped), so stored XSS is not practically exploitable — this advisory does not overstate that vector.

## Proof of Concept

```
# CONTROL: low-privilege account views private product — denied
GET /index.php?m=product&f=view&productID=1
→ HTTP 302 redirect away (acl=private, no access)

# ATTACK: same account injects a comment into the same product
POST /index.php?m=action&f=comment&objectType=product&objectID=1
Referer: http://TARGET/index.php
Content: actioncomment=INJECTED-BY-LOWPRIV
→ zt_action: id=52 objectType=product objectID=1 actor=lowpriv action=commented

# BATCH: insertion succeeds for project/execution/bug/testcase/feedback/
#        doc/user/caselib/release/product/task (11 types)
```

## Fix Recommendation

Enforce object-level ACL for every `objectType` in `comment()` before writing.

## Credit

WhiteSRC — 2026-12-01
