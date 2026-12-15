Point 6.2.2(c) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities lay down security requirements regarding development environments.

This test runs six built-in checks and requires all of them:

- [AZDO.1031](https://maester.dev/docs/tests/AZDO.1031) passes when the organisation validates the expiration of SSH keys;
- [AZDO.1032](https://maester.dev/docs/tests/AZDO.1032) passes when the tenant restricts the creation of global personal access tokens;
- [AZDO.1033](https://maester.dev/docs/tests/AZDO.1033) passes when the tenant revokes leaked personal access tokens automatically;
- [AZDO.1035](https://maester.dev/docs/tests/AZDO.1035) passes when the tenant limits the lifespan of personal access tokens;
- [AZDO.1036](https://maester.dev/docs/tests/AZDO.1036) passes when the tenant restricts full-scope personal access tokens;
- [AZDO.1037](https://maester.dev/docs/tests/AZDO.1037) passes when the organisation restricts the creation of personal access tokens.

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason.

Seen in the lab, with the Azure DevOps Administrator role: for a policy that had never been set in the tenant, Azure DevOps returned nothing, and `AZDO.1032`, `AZDO.1033`, `AZDO.1035` and `AZDO.1036` were skipped with a message about permissions; once its policy was set, `AZDO.1032` gave a verdict, on and off. Deduced, not seen: the other three give a verdict once their policy is set.

**What a pass supports.** Security requirements on the credentials of the development environment are applied: personal access tokens are restricted, limited in time and in scope, revoked when leaked, and SSH keys expire. `AZDO.1035` reports the maximum lifespan that is set and `AZDO.1037` the users and groups exempted, without judging them; the tokens already issued are not read. This is technical evidence for 6.2.2(c), within that scope. Azure DevOps organisations other than the one Maester connects to, and development platforms outside Microsoft, are not read.

**Interpretation.** Point 6.2.2(c) asks the entity to lay down security requirements for its development environments. The checks read settings that apply requirements of this kind: reading them in place of the entity's own requirements is ours.

**What a fail means.** At least one of these token or key policies is off. Read the results of the checks under **What Maester found**.

#### Remediation action

Follow the remediation of [AZDO.1031](https://maester.dev/docs/tests/AZDO.1031), [AZDO.1032](https://maester.dev/docs/tests/AZDO.1032), [AZDO.1033](https://maester.dev/docs/tests/AZDO.1033), [AZDO.1035](https://maester.dev/docs/tests/AZDO.1035), [AZDO.1036](https://maester.dev/docs/tests/AZDO.1036) and [AZDO.1037](https://maester.dev/docs/tests/AZDO.1037).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.2.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [AZDO.1031 on maester.dev](https://maester.dev/docs/tests/AZDO.1031)
- [AZDO.1032 on maester.dev](https://maester.dev/docs/tests/AZDO.1032)
- [AZDO.1033 on maester.dev](https://maester.dev/docs/tests/AZDO.1033)
- [AZDO.1035 on maester.dev](https://maester.dev/docs/tests/AZDO.1035)
- [AZDO.1036 on maester.dev](https://maester.dev/docs/tests/AZDO.1036)
- [AZDO.1037 on maester.dev](https://maester.dev/docs/tests/AZDO.1037)

<!--- Results --->
%TestResult%
