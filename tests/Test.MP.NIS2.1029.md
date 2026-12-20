Point 6.7.2(f) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities explicitly forbid or deactivate unneeded connections and services.

This test requires both of the following built-in checks.

- [CIS.M365.5.2.2.3](https://maester.dev/docs/tests/CIS.M365.5.2.2.3) requires one enabled Conditional Access policy that blocks both Exchange ActiveSync and other legacy clients, as in `MP.NIS2.1016`.
- [CIS.M365.5.2.2.12](https://maester.dev/docs/tests/CIS.M365.5.2.2.12) requires an enabled Conditional Access policy that blocks the device code flow.

Each policy must target all users and all cloud apps, with no other condition that narrows its scope. Neither check evaluates user or group exclusions or the types of guests and external users excluded.

The CIS v7 checks ignore application exclusions. CIS v8 considers both excluded application IDs and filters in exclude mode. A policy with such exclusions cannot satisfy the legacy authentication check. The device code check returns **Investigate** if it finds qualifying policies but all of them exclude applications. Review the reasons for these exclusions.

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason. Conditional Access needs Microsoft Entra ID P1.

**What a pass supports.** Conditional Access policies block legacy authentication and the device code flow for the users and applications they cover. `CISA.MS.AAD.1.1` accepts separate policies for Exchange ActiveSync and other legacy clients. `MT.1052` can accept a compliant or domain joined device instead of a block. This test uses the two CIS checks for their stricter criteria. This is technical evidence for 6.7.2(f) within that scope. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**Interpretation.** The entity decides which connections it needs. We use the two sign-in methods identified by the CIS benchmark as examples. An entity that needs the device code flow for some devices can fail this test and still meet the point.

**What a fail means.** For at least one of the two sign-in methods, no enabled policy meets the conditions above. Read the results of the checks under **What Maester found**.

#### Remediation action

Follow the remediation of [CIS.M365.5.2.2.3](https://maester.dev/docs/tests/CIS.M365.5.2.2.3) and [CIS.M365.5.2.2.12](https://maester.dev/docs/tests/CIS.M365.5.2.2.12).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.7.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [CIS.M365.5.2.2.3 on maester.dev](https://maester.dev/docs/tests/CIS.M365.5.2.2.3)
- [CIS.M365.5.2.2.12 on maester.dev](https://maester.dev/docs/tests/CIS.M365.5.2.2.12)

<!--- Results --->
%TestResult%
