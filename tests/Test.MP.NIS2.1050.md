Point 3.2.5 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities maintain and back up logs for a predefined period and protect them from unauthorised access or changes.

This test runs one built-in check, [MT.1100](https://maester.dev/docs/tests/MT.1100), which reads the diagnostic settings of Microsoft Intune (`microsoft.intune/diagnosticSettings`) and passes when at least one of them sends the `AuditLogs` category to a Log Analytics workspace, a storage account or an event hub.

The test takes the verdict of the check: it is skipped when the check does not reach a verdict, such as for a missing licence or connection, and ends in error when the check does.

**What a pass supports.** The audit logs of Microsoft Intune, which record changes to its configuration, leave the service for a destination where they can be kept longer and apart from it. The other Intune log categories, the destination, how long it keeps the logs and who can change them are not read. This is technical evidence for 3.2.5, within that scope. Logs of services other than Microsoft Intune, and what the destination does with the logs it receives, are not read.

**Interpretation.** Point 3.2.5 asks that logs be kept, backed up and protected. The check reads that they are sent elsewhere: reading the export as evidence that they are kept and backed up is ours.

**What a fail means.** No diagnostic setting of Microsoft Intune sends its audit logs anywhere. Read the results of the check under **What Maester found**.

#### Remediation action

Follow the remediation of [MT.1100](https://maester.dev/docs/tests/MT.1100).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 3.2.5](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [MT.1100 on maester.dev](https://maester.dev/docs/tests/MT.1100)

<!--- Results --->
%TestResult%
