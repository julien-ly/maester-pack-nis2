Point 12.2.2(c) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities provide in their asset handling policy that transfers take place in a secure manner, according to the type of asset.

This test requires both built-in checks to pass. [CIS.M365.3.2.1](https://maester.dev/docs/tests/CIS.M365.3.2.1) looks for an enabled data loss prevention policy (`Mode` set to `Enable`). [CIS.M365.3.2.2](https://maester.dev/docs/tests/CIS.M365.3.2.2) looks for an enabled policy covering Microsoft Teams for all accounts without administrative unit scope.

- Maester 3.0.0 excludes Copilot policies and does not read rules. A policy with a Teams exception cannot satisfy `CIS.M365.3.2.2`.
- In Maester 3.1.0-rc04, `CIS.M365.3.2.1` requires an Exchange, SharePoint, OneDrive or Teams location. `CIS.M365.3.2.2` requires at least one enabled rule on the Teams policy. A qualifying policy without exceptions passes. If the only qualifying policies have Teams exceptions, the check returns `Investigate` for manual review.

A failed check takes precedence. Otherwise a missing licence or connection can leave the test without a verdict.

**What a pass supports.** Data loss prevention policies are on, including for Teams. Neither version verifies whether a transfer is blocked.

**Interpretation.** Point 12.2.2(c) calls for secure transfers according to the type of asset. We treat these policy settings as partial evidence for transfers within Microsoft 365.

**What a fail means.** No enabled policy meets the conditions of at least one check. For example, a Teams policy in test mode fails to qualify in both versions. In Maester 3.1.0-rc04 an enabled Teams policy without an enabled rule also fails to qualify. See the individual checks under **What Maester found**.

#### Remediation action

Follow the remediation of [CIS.M365.3.2.1](https://maester.dev/docs/tests/CIS.M365.3.2.1) and [CIS.M365.3.2.2](https://maester.dev/docs/tests/CIS.M365.3.2.2).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 12.2.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [CIS.M365.3.2.1 on maester.dev](https://maester.dev/docs/tests/CIS.M365.3.2.1)
- [CIS.M365.3.2.2 on maester.dev](https://maester.dev/docs/tests/CIS.M365.3.2.2)

<!--- Results --->
%TestResult%
