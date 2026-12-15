Point 6.9.1 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities protect their network and information systems against malicious and unauthorised software.

This test runs three built-in checks and requires all of them:

- [CIS.M365.2.1.2](https://maester.dev/docs/tests/CIS.M365.2.1.2) passes when the common attachment types filter of the default anti-malware policy is on and covers the file types of the CIS list;
- [CISA.MS.EXO.10.2](https://maester.dev/docs/tests/CISA.MS.EXO.10.2) passes when every enabled anti-malware policy uses the quarantine policy `AdminOnlyAccessPolicy`, so that only administrators can release messages quarantined as malware; with no enabled policy, it passes with nothing to read;
- [CIS.M365.2.1.5](https://maester.dev/docs/tests/CIS.M365.2.1.5) passes when Safe Attachments for SharePoint, OneDrive and Microsoft Teams is on (`EnableATPForSPOTeamsODB`), Safe Documents is on (`EnableSafeDocs`) and users cannot open a file that Safe Documents flags (`AllowSafeDocsOpen` false).

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason. Safe Attachments needs Microsoft Defender for Office 365 Plan 1. Safe Documents needs a licence that Defender for Office 365 alone does not bring, such as Microsoft 365 E5 or A5: without it, `CIS.M365.2.1.5` fails, which maester365/maester#2839 addresses.

**What a pass supports.** Email and the files of SharePoint, OneDrive and Teams are protected against malicious software: risky attachment types are filtered, only administrators release quarantined malware, and Safe Attachments and Safe Documents are on. For the attachment filter, only the default anti-malware policy is read. Devices are read by `MP.NIS2.1035`. This is technical evidence for 6.9.1, within that scope. Systems and services outside this Microsoft 365 tenant are not read.

**What a fail means.** At least one of these protections is missing. Read the results of the checks under **What Maester found**.

#### Remediation action

Follow the remediation of [CIS.M365.2.1.2](https://maester.dev/docs/tests/CIS.M365.2.1.2), [CISA.MS.EXO.10.2](https://maester.dev/docs/tests/CISA.MS.EXO.10.2) and [CIS.M365.2.1.5](https://maester.dev/docs/tests/CIS.M365.2.1.5).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.9.1](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [CIS.M365.2.1.2 on maester.dev](https://maester.dev/docs/tests/CIS.M365.2.1.2)
- [CISA.MS.EXO.10.2 on maester.dev](https://maester.dev/docs/tests/CISA.MS.EXO.10.2)
- [CIS.M365.2.1.5 on maester.dev](https://maester.dev/docs/tests/CIS.M365.2.1.5)

<!--- Results --->
%TestResult%
