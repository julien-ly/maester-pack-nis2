Point 6.2.2(c) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities lay down security requirements regarding development environments.

This test runs seven built-in checks and requires all of them:

- [AZDO.1015](https://maester.dev/docs/tests/AZDO.1015) passes when only the variables marked settable at queue time can be set when a run is queued;
- [AZDO.1016](https://maester.dev/docs/tests/AZDO.1016) passes when the job authorization scope of non-release pipelines is limited to the current project;
- [AZDO.1017](https://maester.dev/docs/tests/AZDO.1017) passes when the job authorization scope of classic release pipelines is limited to the current project;
- [AZDO.1018](https://maester.dev/docs/tests/AZDO.1018) passes when YAML pipelines can reach only the repositories they reference explicitly;
- [AZDO.1022](https://maester.dev/docs/tests/AZDO.1022) passes when `forkProtectionEnabled` is true. AZDO.1022 uses forkProtectionEnabled. The displayed settings for secrets, job scope and the comment requirement do not determine its verdict;
- [AZDO.1023](https://maester.dev/docs/tests/AZDO.1023) passes when tasks from the Visual Studio Marketplace are disabled;
- [AZDO.1025](https://maester.dev/docs/tests/AZDO.1025) passes when the arguments of shell tasks are validated.

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason.

**What a pass supports.** Security requirements on one part of the development environment, the pipelines of the organisation, are applied: a run reaches only its project and the repositories it names, takes no arbitrary variables, runs no Marketplace task and validates shell arguments. Project-level settings, agents, service connections and other development tools are not read. This is technical evidence for 6.2.2(c), within that scope. Azure DevOps organisations other than the one Maester connects to, and development platforms outside Microsoft, are not read.

**Interpretation.** Point 6.2.2(c) asks the entity to lay down security requirements for its development environments. The checks read settings that apply requirements of this kind: reading them in place of the entity's own requirements is ours.

**What a fail means.** At least one of these pipeline settings is off in the organisation. Read the results of the checks under **What Maester found**.

#### Remediation action

Follow the remediation of [AZDO.1015](https://maester.dev/docs/tests/AZDO.1015), [AZDO.1016](https://maester.dev/docs/tests/AZDO.1016), [AZDO.1017](https://maester.dev/docs/tests/AZDO.1017), [AZDO.1018](https://maester.dev/docs/tests/AZDO.1018), [AZDO.1022](https://maester.dev/docs/tests/AZDO.1022), [AZDO.1023](https://maester.dev/docs/tests/AZDO.1023) and [AZDO.1025](https://maester.dev/docs/tests/AZDO.1025).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.2.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [AZDO.1015 on maester.dev](https://maester.dev/docs/tests/AZDO.1015)
- [AZDO.1016 on maester.dev](https://maester.dev/docs/tests/AZDO.1016)
- [AZDO.1017 on maester.dev](https://maester.dev/docs/tests/AZDO.1017)
- [AZDO.1018 on maester.dev](https://maester.dev/docs/tests/AZDO.1018)
- [AZDO.1022 on maester.dev](https://maester.dev/docs/tests/AZDO.1022)
- [AZDO.1023 on maester.dev](https://maester.dev/docs/tests/AZDO.1023)
- [AZDO.1025 on maester.dev](https://maester.dev/docs/tests/AZDO.1025)

<!--- Results --->
%TestResult%
