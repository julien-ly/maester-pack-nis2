Point 3.2.3(c) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities include in their logs, where appropriate, access to systems and applications.

This test runs three built-in checks and requires all of them:

- [CIS.M365.6.1.1](https://maester.dev/docs/tests/CIS.M365.6.1.1) passes when `AuditDisabled` is false in the organisation configuration, so that mailbox auditing is on by default for every mailbox;
- [CIS.M365.6.1.2](https://maester.dev/docs/tests/CIS.M365.6.1.2) reads every user mailbox and passes when auditing is on and the actions audited for administrators, delegates and owners include the set that the CIS benchmark recommends, `MailItemsAccessed` included;
- [CIS.M365.6.1.3](https://maester.dev/docs/tests/CIS.M365.6.1.3) passes when no account bypasses mailbox audit logging.

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason.

**What a pass supports.** Access to user mailboxes, by their owners, delegates and administrators, is recorded for the actions that the benchmark recommends. User mailboxes only: other mailboxes and access to other applications are not read here. This is technical evidence for 3.2.3(c), within that scope. Systems and services outside this Microsoft 365 tenant are not read.

**Interpretation.** Point 3.2.3(c) asks that logs include access to systems and applications. The checks read that mailbox auditing is on and records the recommended actions: reading that setting as those logs, for mailboxes, is ours.

**What a fail means.** Mailbox auditing is off for the organisation, a user mailbox does not audit an action that the benchmark recommends, or an account bypasses the audit. Read the results of the checks under **What Maester found**.

#### Remediation action

Follow the remediation of [CIS.M365.6.1.1](https://maester.dev/docs/tests/CIS.M365.6.1.1), [CIS.M365.6.1.2](https://maester.dev/docs/tests/CIS.M365.6.1.2) and [CIS.M365.6.1.3](https://maester.dev/docs/tests/CIS.M365.6.1.3).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 3.2.3](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [CIS.M365.6.1.1 on maester.dev](https://maester.dev/docs/tests/CIS.M365.6.1.1)
- [CIS.M365.6.1.2 on maester.dev](https://maester.dev/docs/tests/CIS.M365.6.1.2)
- [CIS.M365.6.1.3 on maester.dev](https://maester.dev/docs/tests/CIS.M365.6.1.3)

<!--- Results --->
%TestResult%
