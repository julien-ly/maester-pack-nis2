Point 6.2.2(d) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities establish and implement security testing processes in the development life cycle.

This test runs six built-in checks and requires all of them:

- [AZDO.1039](https://maester.dev/docs/tests/AZDO.1039) passes when new repositories are enrolled in Secret Protection automatically;
- [AZDO.1040](https://maester.dev/docs/tests/AZDO.1040) passes when every existing Git repository is enrolled in Secret Protection;
- [AZDO.1041](https://maester.dev/docs/tests/AZDO.1041) passes when push protection blocks secrets in every repository enrolled in Secret Protection;
- [AZDO.1042](https://maester.dev/docs/tests/AZDO.1042) passes when new repositories are enrolled in Code Security automatically;
- [AZDO.1043](https://maester.dev/docs/tests/AZDO.1043) passes when every existing Git repository is enrolled in Code Security;
- [AZDO.1044](https://maester.dev/docs/tests/AZDO.1044) passes when dependency scanning and CodeQL alerts are on in every repository enrolled in Code Security.

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason. GitHub Secret Protection and GitHub Code Security for Azure DevOps, billed per active committer.

**What a pass supports.** Security testing runs in the development life cycle of the organisation: secrets, vulnerable dependencies and code flaws are looked for in every repository, and secret pushes are blocked. Whether alerts are handled, other testing such as penetration tests, and repositories outside Azure Repos are not read. This is technical evidence for 6.2.2(d), within that scope. Azure DevOps organisations other than the one Maester connects to, and development platforms outside Microsoft, are not read.

**Interpretation.** Point 6.2.2(d) asks for security testing processes. The checks read that scanning tools are on: reading them as those processes is ours.

**What a fail means.** A repository is not enrolled, or push protection, dependency scanning or CodeQL alerts are off. Read the results of the checks under **What Maester found**.

#### Remediation action

Follow the remediation of [AZDO.1039](https://maester.dev/docs/tests/AZDO.1039), [AZDO.1040](https://maester.dev/docs/tests/AZDO.1040), [AZDO.1041](https://maester.dev/docs/tests/AZDO.1041), [AZDO.1042](https://maester.dev/docs/tests/AZDO.1042), [AZDO.1043](https://maester.dev/docs/tests/AZDO.1043) and [AZDO.1044](https://maester.dev/docs/tests/AZDO.1044).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.2.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [AZDO.1039 on maester.dev](https://maester.dev/docs/tests/AZDO.1039)
- [AZDO.1040 on maester.dev](https://maester.dev/docs/tests/AZDO.1040)
- [AZDO.1041 on maester.dev](https://maester.dev/docs/tests/AZDO.1041)
- [AZDO.1042 on maester.dev](https://maester.dev/docs/tests/AZDO.1042)
- [AZDO.1043 on maester.dev](https://maester.dev/docs/tests/AZDO.1043)
- [AZDO.1044 on maester.dev](https://maester.dev/docs/tests/AZDO.1044)

<!--- Results --->
%TestResult%
