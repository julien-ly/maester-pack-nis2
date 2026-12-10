# Changelog

## 0.1.1

- `Support.Tests` in the guide points to the issues of this repository instead of Maester's: the pack page showed
  Maester's open issues as this pack's. Problems with the logic of a check still go to Maester, as the README says.
- The 0.1.0 entries for `MP.NIS2.1003` and `MP.NIS2.1005` match the release notes of v0.1.0.
- No change to the tests or their results.

## 0.1.0

First release: six tests that report Maester checks as technical evidence for points of section 11 (access
control) of the Annex to Commission Implementing Regulation (EU) 2024/2690.

- `MP.NIS2.1001`, 11.3.2(c): privileged Microsoft Entra directory roles, through `CIS.M365.5.3.1`.
- `MP.NIS2.1002`, 11.2.2(d): guest access in scope and in duration, through `CISA.MS.AAD.8.1` and `CIS.M365.7.2.9`.
- `MP.NIS2.1003` (preview), 11.5.4: enabled accounts with no interactive sign-in attempt within the period set by
  `Nis2.InactiveDays`, through `DISA.V-270204`.
- `MP.NIS2.1004`, 11.6.2(d): smart lockout threshold, through `CIS.M365.5.2.3.8`.
- `MP.NIS2.1005` (preview), 11.6.2(e): idle session timeout of Microsoft 365 web apps, through `DISA.V-273867`.
- `MP.NIS2.1006`, 11.7.1: multifactor authentication for all users and all cloud apps, through
  `CIS.M365.5.2.2.2`.
- The framework file lists the 41 leaf entries of section 11.
- Settings `Nis2.InactiveDays`, `Nis2.LockoutThreshold` and `Nis2.IdleSessionMinutes`, with no default.
- Requires Maester 3.0 or later.
