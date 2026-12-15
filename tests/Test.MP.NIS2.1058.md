Points 3.2.3(f) and 3.2.5 of the Annex to Commission Implementing Regulation (EU) 2024/2690 ask that the relevant entities include in their logs, where appropriate, access or changes to critical configuration and backup files (3.2.3(f)) and maintain and back up logs for a predefined period and protect them from unauthorised access or changes (3.2.5).

This test runs two built-in checks and requires all of them:

- [AZDO.1002](https://maester.dev/docs/tests/AZDO.1002) passes when the organisation logs audit events;
- [AZDO.1010](https://maester.dev/docs/tests/AZDO.1010) passes when at least one audit stream sends the audit events of the organisation out of it.

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason.

**What the checks evaluate.** `AZDO.1002` reads the security policies of the Azure DevOps organisation and passes when audit events are logged. `AZDO.1010` passes when at least one audit stream sends them out of the organisation; it is skipped with a service principal. In Maester 3.0.0, `AZDO.1010` is skipped, not failed, when the organisation has no audit stream, so the part of 3.2.5 can give no fail. Should `AZDO.1010` leave Maester (pull request [#2491](https://github.com/maester365/maester/pull/2491)), the test is skipped and its reason names the installed version.

**What a pass supports.** Changes to the configuration of the Azure DevOps organisation, its policies, permissions and pipelines, are logged, and the log leaves the organisation for a destination where it can be kept longer. The destination, how long it keeps the events and backup files are not read. With no audit stream, `AZDO.1010` is skipped rather than failed in Maester 3.0.0. This is technical evidence for 3.2.3(f) and 3.2.5, within that scope. Azure DevOps organisations other than the one Maester connects to, and development platforms outside Microsoft, are not read.

**Interpretation.** Point 3.2.5 asks that logs be kept, backed up and protected. The checks read that the audit log exists and is sent elsewhere: reading the stream as evidence that it is kept and backed up is ours.

**What a fail means.** Audit events are not logged, or the audit streams of the organisation exist but none is enabled; in Maester 3.0.0, an organisation with no audit stream at all gives a skip, not a fail. Read the results of the checks under **What Maester found**.

#### Remediation action

Follow the remediation of [AZDO.1002](https://maester.dev/docs/tests/AZDO.1002) and [AZDO.1010](https://maester.dev/docs/tests/AZDO.1010).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 3.2.3](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 3.2.5](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [AZDO.1002 on maester.dev](https://maester.dev/docs/tests/AZDO.1002)
- [AZDO.1010 on maester.dev](https://maester.dev/docs/tests/AZDO.1010)

<!--- Results --->
%TestResult%
