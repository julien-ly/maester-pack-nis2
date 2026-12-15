Points 3.2.1 and 3.2.3(e) of the Annex to Commission Implementing Regulation (EU) 2024/2690 ask that the relevant entities lay down procedures and use tools to monitor and log activities on their network and information systems, to detect events that could be considered as incidents (3.2.1) and include in their logs, where appropriate, all privileged access to systems and applications and the activities of administrative accounts (3.2.3(e)).

This test runs one built-in check, [CIS.M365.3.1.1](https://maester.dev/docs/tests/CIS.M365.3.1.1), which reads whether Microsoft 365 audit log search is on (`UnifiedAuditLogIngestionEnabled`), through Exchange Online, as for `MP.NIS2.1011`.

The test takes the verdict of the check: it is skipped when the check does not reach a verdict, such as for a missing licence or connection, and ends in error when the check does.

**What a pass supports.** Microsoft Purview records user and admin activity across the Microsoft 365 services in the unified audit log: a tool that logs activities, for 3.2.1, and the activities of administrators, for 3.2.3(e). Not the procedures, the monitoring or the detection that 3.2.1 also asks for, nor who reviews the log, nor privileged access outside Microsoft 365. This is technical evidence for 3.2.1 and 3.2.3(e), within that scope. Systems and services outside this Microsoft 365 tenant are not read.

**Interpretation.** Points 3.2.1 and 3.2.3(e) ask for activities to be monitored and logged, privileged access and administrative activity included. The check reads that the unified audit log is on: reading that setting as the logging the points ask for is ours.

**What a fail means.** The unified audit log is off: Microsoft 365 activity is not recorded there. Read the results of the check under **What Maester found**.

#### Remediation action

Follow the remediation of [CIS.M365.3.1.1](https://maester.dev/docs/tests/CIS.M365.3.1.1).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 3.2.1](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 3.2.3](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [CIS.M365.3.1.1 on maester.dev](https://maester.dev/docs/tests/CIS.M365.3.1.1)

<!--- Results --->
%TestResult%
