# Changelog

## 0.2.0

Twelve tests for eleven more points of section 11, and a framework limited to the Microsoft side of the section: with
the six tests of 0.1.x, 17 of the 29 Microsoft-side entries have a test.

- `MP.NIS2.1007`, 11.2.2(a): users cannot register applications unless a role allows it, through `CIS.M365.5.1.2.2`.
- `MP.NIS2.1008`, 11.2.2(a): user consent to applications turned off or limited to the low-risk or recommended
  policy, through `EIDSCA.AP08`. Skipped with Microsoft's default consent settings.
- `MP.NIS2.1009`, 11.2.2(c): approval to activate Global Administrator and Privileged Role Administrator, through
  `CIS.M365.5.3.4` and `CIS.M365.5.3.5`.
- `MP.NIS2.1010`, 11.2.2(c): admin consent workflow with notified reviewers, through `CISA.MS.AAD.5.3`.
- `MP.NIS2.1011`, 11.2.2(f) and 11.5.2(d): Microsoft 365 unified audit log turned on, through `CIS.M365.3.1.1`.
- `MP.NIS2.1012`, 11.3.2(a): multifactor authentication or an authentication strength for the administrative roles,
  through `CIS.M365.5.2.2.1`.
- `MP.NIS2.1013`, 11.4.1: compliant or hybrid joined device among the grant controls for the administrative roles,
  through `MT.1014`.
- `MP.NIS2.1014`, 11.4.2(c): multifactor authentication among the grant controls for Azure management, through
  `MT.1008`.
- `MP.NIS2.1015`, 11.5.3: sign-in blocked for shared mailboxes, through `CIS.M365.1.2.2`.
- `MP.NIS2.1016`, 11.6.1: legacy authentication blocked, through `CIS.M365.5.2.2.3`.
- `MP.NIS2.1017`, 11.6.2(c): multifactor authentication and password change for high user risk, through
  `CIS.M365.5.2.2.6`. A policy that requires risk remediation fails the check.
- `MP.NIS2.1018`, 11.6.3: phishing-resistant authentication for the administrative roles, through
  `CIS.M365.5.2.2.5`.
- The framework file keeps the 29 leaf entries of section 11 that a Microsoft environment can show, out of 41: an
  entry stays when it is technical on the Microsoft side or mixed. The 12 entries that only organisational measures
  can meet, all of 11.1 among them, are left out and are evidenced outside the pack.
- The banner shows the 29 entries of the framework, by sub-section.
- The Conditional Access tests follow the rule of `MP.NIS2.1006`: the users, groups and guest or external user types
  that a policy excludes, and an application filter, are not evaluated, and each test page says so.
- The pack now uses Exchange Online, for `MP.NIS2.1011` and `MP.NIS2.1015`. App-only, the app gets the Exchange
  Online roles View-Only Configuration and View-Only Recipients, with no Microsoft Entra role, as the README
  describes. All 18 tests were run app-only that way and gave the same results as delegated.
- The pages of the six tests of 0.1.x point to the result under What Maester found, where the report shows it. Those
  of `MP.NIS2.1003` and `MP.NIS2.1005` state more closely what a pass shows, and that of `MP.NIS2.1006` how its grant
  controls combine. The settings say that a test is skipped when it gets no value. No change to the checks that the
  tests run, to the helper or to the settings themselves.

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
