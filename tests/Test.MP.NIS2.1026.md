Point 3.5.2(a) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities include incident containment in their incident response procedures, to prevent the consequences of an incident from spreading.

This test runs four built-in checks and requires all of them:

- [ORCA.120.1](https://maester.dev/docs/tests/ORCA.120.1) passes when zero-hour auto purge is on for phishing;
- [ORCA.120.2](https://maester.dev/docs/tests/ORCA.120.2) passes when it is on for malware;
- [ORCA.120.3](https://maester.dev/docs/tests/ORCA.120.3) passes when it is on for spam;
- [CIS.M365.2.4.4](https://maester.dev/docs/tests/CIS.M365.2.4.4) checks `ZapEnabled` in every Teams protection policy returned. With an empty list, this check passes in Maester 3.0.0 and fails in Maester 3.1.0-rc04. The latter also reports exclusions for review without changing the verdict.

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason. `CIS.M365.2.4.4` declares Microsoft Defender for Office 365 Plan 2, so Maester skips it without Plan 2, although Microsoft makes zero-hour auto purge for Teams available with Plan 1 too.

**What a pass supports.** Zero-hour auto purge is on in the returned policies. In Maester 3.0.0, check that Teams actually returned a policy. `SpamAction` and `PhishSpamAction` can prevent action after delivery.

**Interpretation.** Point 3.5.2 describes the stages of the response procedures. The checks read a setting that contains threats after delivery: reading that setting in place of the containment stage of the procedures is ours.

**What a fail means.** Zero-hour auto purge is off for at least one threat type or for Teams, or Maester 3.1.0-rc04 found no Teams protection policy. See the individual checks under **What Maester found**.

#### Remediation action

Follow the remediation of [ORCA.120.1](https://maester.dev/docs/tests/ORCA.120.1), [ORCA.120.2](https://maester.dev/docs/tests/ORCA.120.2), [ORCA.120.3](https://maester.dev/docs/tests/ORCA.120.3) and [CIS.M365.2.4.4](https://maester.dev/docs/tests/CIS.M365.2.4.4).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 3.5.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [ORCA.120.1 on maester.dev](https://maester.dev/docs/tests/ORCA.120.1)
- [ORCA.120.2 on maester.dev](https://maester.dev/docs/tests/ORCA.120.2)
- [ORCA.120.3 on maester.dev](https://maester.dev/docs/tests/ORCA.120.3)
- [CIS.M365.2.4.4 on maester.dev](https://maester.dev/docs/tests/CIS.M365.2.4.4)

<!--- Results --->
%TestResult%
