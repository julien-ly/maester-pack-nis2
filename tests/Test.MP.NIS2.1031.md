Point 6.7.2(g) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities where appropriate, allow access to their network and information systems only from devices they authorise.

This test runs three built-in checks and requires all of them:

- [CIS.M365.5.2.2.9](https://maester.dev/docs/tests/CIS.M365.5.2.2.9) passes when an enabled Conditional Access policy lists device compliance and optionally hybrid join under OR, for all users in all cloud apps;
- [CIS.M365.5.1.4.1](https://maester.dev/docs/tests/CIS.M365.5.1.4.1) passes when only selected users or groups, or no one, can join devices to Microsoft Entra ID;
- [CIS.M365.5.2.2.10](https://maester.dev/docs/tests/CIS.M365.5.2.2.10) passes when an enabled Conditional Access policy lists device compliance and optionally hybrid join under OR, to register security information.

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason. Conditional Access needs Microsoft Entra ID P1.

**What a pass supports.** Device join is restricted and the access and registration policies list device compliance, optionally with hybrid join, under OR. The CIS v7 verdict does not cover authentication strengths, terms of use, custom grants or application exclusions. CIS.M365.5.2.2.9 and CIS.M365.5.2.2.10 require OR even for a single built-in grant. AND fails with compliantDevice alone. Hybrid join alone also fails. An alternative outside builtInControls can permit access. User and group exclusions do not affect the verdict. For CIS v8, 5.2.2.9 asks for investigation if every otherwise qualifying policy excludes applications by ID or by an exclusion filter. The checks do not test network access.

**Interpretation.** The point asks that access come only from devices the entity authorises. The checks read Conditional Access policies and the device join setting: reading the selected controls in place of the authorisation of devices is ours.

**What a fail means.** At least one of the three conditions is not met. Read the results of the checks under **What Maester found**.

#### Remediation action

Follow the remediation of [CIS.M365.5.2.2.9](https://maester.dev/docs/tests/CIS.M365.5.2.2.9), [CIS.M365.5.1.4.1](https://maester.dev/docs/tests/CIS.M365.5.1.4.1) and [CIS.M365.5.2.2.10](https://maester.dev/docs/tests/CIS.M365.5.2.2.10).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.7.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [CIS.M365.5.2.2.9 on maester.dev](https://maester.dev/docs/tests/CIS.M365.5.2.2.9)
- [CIS.M365.5.1.4.1 on maester.dev](https://maester.dev/docs/tests/CIS.M365.5.1.4.1)
- [CIS.M365.5.2.2.10 on maester.dev](https://maester.dev/docs/tests/CIS.M365.5.2.2.10)

<!--- Results --->
%TestResult%
