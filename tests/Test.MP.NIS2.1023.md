Point 3.2.2 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities automate monitoring to the extent feasible, and carry it out continuously or at periodic intervals.

Both checks must pass.

- The pack runs `CISA.MS.EXO.16.1` when available. Otherwise it applies the same rule to `Get-MtExo -Request ProtectionAlert`. It counts rows with an expected `ExchangeObjectId` and `NotificationEnabled` on. The count must be exactly six, or seven if `Get-MtLicenseInformation -Product MdoV2` reports Plan 2. The seventh policy covers clicks on potentially malicious URLs. An empty list fails. As in Maester 3.0.0, a duplicate can mask a missing policy.
- [ORCA.242](https://maester.dev/docs/tests/ORCA.242) checks the system alerts returned for automated investigation and response. It checks whether those alerts are enabled and ignores alerts that were not returned.

A failed check takes precedence over an error, and an error takes precedence over a skipped check such as an access denial. This test and `ORCA.242` declare `ATP_ENTERPRISE`. In Maester builds with fix #2951, `ORCA.242` also skips when the Exchange Online session lacks `Get-AtpPolicyForO365`. Automated investigation and response requires Plan 2. A pass does not establish that the tenant has that plan.

**What a pass supports.** The alert policies are set to notify and the automated investigation alerts evaluated by ORCA are enabled. The checks do not confirm alert delivery, recipients, investigations, false-positive handling or monitoring of other workloads. This is technical evidence for 3.2.2 within this Microsoft 365 tenant.

**Interpretation.** Point 3.2.2 asks for automated monitoring. We treat notification settings and enabled triggers as evidence of how the organisation configures part of that monitoring.

**What a fail means.** The notification count differs from the expected count or ORCA found a disabled alert. Read the results under **What Maester found**.

#### Remediation action

In Microsoft Defender, review the [alert policies](https://security.microsoft.com/alertpoliciesv2) against the [six or seven policies listed by Maester 3.0.0](https://github.com/maester365/maester/blob/c176c6631ed37fcd3bfbc8ae2182d45a05888a3c/tests/cisa/exchange/Test.CISA.MS.EXO.16.1.ps1#L41-L51). Check the notification setting and recipients for each one. Follow the remediation for [ORCA.242](https://maester.dev/docs/tests/ORCA.242) for disabled triggers.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 3.2.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [ORCA.242 on maester.dev](https://maester.dev/docs/tests/ORCA.242)

<!--- Results --->
%TestResult%
