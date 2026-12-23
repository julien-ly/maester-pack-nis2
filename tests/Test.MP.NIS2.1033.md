Point 6.9.1 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities protect their network and information systems against malicious and unauthorised software.

Both built-in checks and the pack’s quarantine check must pass.

- [CIS.M365.2.1.2](https://maester.dev/docs/tests/CIS.M365.2.1.2) passes when the common attachment types filter of the default anti-malware policy is on and covers the file types of the CIS list.
- The pack uses `Get-MtExoThreatPolicyMalware` on all Maester versions. Every enabled anti-malware policy must set `QuarantineTag` to `AdminOnlyAccessPolicy`. Default and preset policies use `IsEnabled`. Other policies count only with an enabled rule linked by `MalwareFilterPolicy`. With no enabled policy the pack skips this check. The required tag also limits release requests. Users cannot release malware themselves.
- [CIS.M365.2.1.5](https://maester.dev/docs/tests/CIS.M365.2.1.5) passes when Safe Attachments for SharePoint, OneDrive and Microsoft Teams is on (`EnableATPForSPOTeamsODB`), Safe Documents is on (`EnableSafeDocs`) and users cannot open a file that Safe Documents flags (`AllowSafeDocsOpen` false).

A failed check takes precedence over an error, and an error takes precedence over a skipped check such as an access denial. With known licences, `CIS.M365.2.1.5` requires `ATP_ENTERPRISE` in Maester 3.0.0 and `SAFEDOCS` in builds with fix #2839. A missing prerequisite skips that check. If licence information is unavailable, Maester attempts the check.

**What a pass supports.** The default anti-malware policy filters risky attachments, the enabled malware policies use AdminOnlyAccessPolicy for quarantine, and Safe Attachments and Safe Documents are on for the workloads covered. Only the default policy is checked for attachment types. Devices are covered by `MP.NIS2.1035`. This is technical evidence for 6.9.1 within this Microsoft 365 tenant.

**What a fail means.** At least one of these protections is missing. Read the results of the checks under **What Maester found**.

#### Remediation action

In Microsoft Defender, review the [anti-malware policies](https://security.microsoft.com/antimalwarev2) and set the quarantine policy for malware to `AdminOnlyAccessPolicy` on every enabled policy. For the other settings, follow the remediation for [CIS.M365.2.1.2](https://maester.dev/docs/tests/CIS.M365.2.1.2) and [CIS.M365.2.1.5](https://maester.dev/docs/tests/CIS.M365.2.1.5).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.9.1](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [CIS.M365.2.1.2 on maester.dev](https://maester.dev/docs/tests/CIS.M365.2.1.2)
- [CIS.M365.2.1.5 on maester.dev](https://maester.dev/docs/tests/CIS.M365.2.1.5)

<!--- Results --->
%TestResult%
