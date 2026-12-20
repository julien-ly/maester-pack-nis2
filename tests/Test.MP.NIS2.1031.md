Point 6.7.2(g) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities where appropriate, allow access to their network and information systems only from devices they authorise.

This test runs three built-in checks and requires all of them:

- [CIS.M365.5.2.2.9](https://maester.dev/docs/tests/CIS.M365.5.2.2.9) passes when an enabled Conditional Access policy requires a compliant device, or optionally a hybrid joined one, for all users in all cloud apps;
- [CIS.M365.5.1.4.1](https://maester.dev/docs/tests/CIS.M365.5.1.4.1) passes when only selected users or groups, or no one, can join devices to Microsoft Entra ID;
- [CIS.M365.5.2.2.10](https://maester.dev/docs/tests/CIS.M365.5.2.2.10) passes when an enabled Conditional Access policy requires a compliant device, or optionally a hybrid joined one, to register security information.

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason. Conditional Access needs Microsoft Entra ID P1.

**What a pass supports.** The policies require a compliant or hybrid joined device for access to Microsoft cloud apps and to register security information, and only the users the entity selects can join devices. Neither Conditional Access check evaluates user or group exclusions or the types of guests and external users excluded. `CIS.M365.5.2.2.9` ignores application exclusions in CIS v7. In CIS v8, it returns **Investigate** if it finds qualifying policies but all of them exclude applications by ID or by a filter in exclude mode. The checks do not assess access to the entity's own network. This is technical evidence for 6.7.2(g), within that scope. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**Interpretation.** The point asks that access come only from devices the entity authorises. The checks read Conditional Access policies and the device join setting: reading what the policies require in place of the authorisation of devices is ours.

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
