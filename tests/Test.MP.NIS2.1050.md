Point 3.2.5 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities maintain and back up logs for a predefined period and protect them from unauthorised access or changes.

This test runs one built-in check, [MT.1100](https://maester.dev/docs/tests/MT.1100), which looks for an enabled `AuditLogs` category in Microsoft Intune diagnostic settings (`microsoft.intune/diagnosticSettings`).

The test takes the verdict of the check: it is skipped when the check does not reach a verdict, such as for a missing licence or connection, and ends in error when the check does.

**What a pass supports.** At least one Intune diagnostic setting that this connection can read enables AuditLogs. The destination type does not affect the verdict. MT.1100 labels Log Analytics, storage accounts and event hubs. Another destination may appear as Unknown. A category group alone does not count as an explicit AuditLogs entry. Actual receipt is outside this check.

**Interpretation.** Point 3.2.5 asks that logs be kept, backed up and protected. The check reads that they are sent elsewhere: reading the export as evidence that they are kept and backed up is ours.

**What a fail means.** The check found no enabled AuditLogs category in the settings it could read.

#### Remediation action

Follow the remediation of [MT.1100](https://maester.dev/docs/tests/MT.1100).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 3.2.5](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [MT.1100 on maester.dev](https://maester.dev/docs/tests/MT.1100)

<!--- Results --->
%TestResult%
