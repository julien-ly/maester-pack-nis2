Point 6.2.2(c) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities lay down security requirements regarding development environments.

This test runs three built-in checks and requires all of them:

- [CIS.GH.1.2.2](https://maester.dev/docs/tests/CIS.GH.1.2.2) passes when members cannot create public or private repositories;
- [CIS.GH.1.3.2](https://maester.dev/docs/tests/CIS.GH.1.3.2) passes when members cannot create teams;
- [CIS.GH.1.3.8](https://maester.dev/docs/tests/CIS.GH.1.3.8) passes when the base permission of members on repositories is strict.

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason.

**What a pass supports.** Members cannot create public or private repositories or teams, and their base repository permission is `none` or `read`. Internal repository creation is informational.

**Interpretation.** Point 6.2.2(c) asks the entity to lay down security requirements for its development environments. The checks read settings that apply requirements of this kind: reading them in place of the entity's own requirements is ours.

**What a fail means.** Members can create repositories or teams, or the base permission on repositories is not strict. Read the results of the checks under **What Maester found**.

#### Remediation action

Follow the remediation of [CIS.GH.1.2.2](https://maester.dev/docs/tests/CIS.GH.1.2.2), [CIS.GH.1.3.2](https://maester.dev/docs/tests/CIS.GH.1.3.2) and [CIS.GH.1.3.8](https://maester.dev/docs/tests/CIS.GH.1.3.8).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.2.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [CIS.GH.1.2.2 on maester.dev](https://maester.dev/docs/tests/CIS.GH.1.2.2)
- [CIS.GH.1.3.2 on maester.dev](https://maester.dev/docs/tests/CIS.GH.1.3.2)
- [CIS.GH.1.3.8 on maester.dev](https://maester.dev/docs/tests/CIS.GH.1.3.8)

<!--- Results --->
%TestResult%
