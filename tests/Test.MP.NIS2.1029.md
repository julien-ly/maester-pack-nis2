Point 6.7.2(f) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities explicitly forbid or deactivate unneeded connections and services.

This test runs three built-in checks and requires all of them:

- [CIS.M365.5.2.2.3](https://maester.dev/docs/tests/CIS.M365.5.2.2.3) passes when an enabled Conditional Access policy blocks both Exchange ActiveSync and other legacy clients for all users and all cloud apps, with no narrowing condition, as for `MP.NIS2.1016`;
- [CIS.M365.5.2.2.12](https://maester.dev/docs/tests/CIS.M365.5.2.2.12) passes when an enabled Conditional Access policy blocks the device code flow for all users and all cloud apps, with no narrowing condition;
- [MT.1185](https://maester.dev/docs/tests/MT.1185) passes when the authorization policy blocks the MSOnline PowerShell module (`blockMsolPowerShell`).

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason. Conditional Access needs Microsoft Entra ID P1.

**What a pass supports.** Three ways to sign in that most entities do not need are blocked by what the policies require. The Conditional Access checks do not read what the policies exclude: users, groups, guests and, for policies on all cloud apps, applications. `CISA.MS.AAD.1.1`, left out as a duplicate, accepts two separate policies for Exchange ActiveSync and other legacy clients and ignores narrowing conditions; `CIS.M365.5.2.2.3` wants one policy that covers both, with no narrowing condition. `MT.1052`, also left out, accepts a policy that requires a compliant or domain joined device for the device code flow; `CIS.M365.5.2.2.12` wants a block. This is technical evidence for 6.7.2(f), within that scope. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**Interpretation.** The point leaves to the entity which connections it does not need. The checks read three that a reference baseline, the CIS benchmark, names: reading that list in place of the entity's decision is ours. An entity that needs the device code flow for some devices fails the test and can still meet the point.

**What a fail means.** At least one of the three is not blocked for everyone. Read the results of the checks under **What Maester found**.

#### Remediation action

Follow the remediation of [CIS.M365.5.2.2.3](https://maester.dev/docs/tests/CIS.M365.5.2.2.3), [CIS.M365.5.2.2.12](https://maester.dev/docs/tests/CIS.M365.5.2.2.12) and [MT.1185](https://maester.dev/docs/tests/MT.1185).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.7.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [CIS.M365.5.2.2.3 on maester.dev](https://maester.dev/docs/tests/CIS.M365.5.2.2.3)
- [CIS.M365.5.2.2.12 on maester.dev](https://maester.dev/docs/tests/CIS.M365.5.2.2.12)
- [MT.1185 on maester.dev](https://maester.dev/docs/tests/MT.1185)

<!--- Results --->
%TestResult%
