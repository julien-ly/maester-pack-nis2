This description applies to CIS Microsoft 365 v7. The pack checks the benchmark version and function name before using the result. If the ID has changed meaning in v8 or the mapping cannot be confirmed, the test is skipped.

Point 3.3.1 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities put in place a simple mechanism allowing their employees, suppliers, and customers to report suspicious events.

This test runs one built-in check, [CIS.M365.8.6.1](https://maester.dev/docs/tests/CIS.M365.8.6.1), which passes when the global messaging policy of Microsoft Teams, and only that one, lets users report security concerns (`AllowSecurityEndUserReporting`), and the report submission policy sends reported junk, not junk and phishing messages to an address of the organisation and sends reported Teams messages to that address rather than to Microsoft: it fails when `ReportChatMessageEnabled` is true or `ReportChatMessageToCustomizedAddressEnabled` is false.

The test takes the verdict of the check: it is skipped when the check does not reach a verdict, such as for a missing licence or connection, and ends in error when the check does.

**What a pass supports.** Employees have a simple way to report suspicious messages, from Outlook and Microsoft Teams, and the reports reach the organisation. Suspicious events that are not messages are not read. This is technical evidence for 3.3.1, within that scope. Reports by suppliers and customers, and channels other than Outlook and Microsoft Teams, are not read.

**What a fail means.** Users cannot report security concerns in Microsoft Teams, or reported messages do not go to an address of the organisation. Read the results of the check under **What Maester found**.

#### Remediation action

Follow the remediation of [CIS.M365.8.6.1](https://maester.dev/docs/tests/CIS.M365.8.6.1).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 3.3.1](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [CIS.M365.8.6.1 on maester.dev](https://maester.dev/docs/tests/CIS.M365.8.6.1)

<!--- Results --->
%TestResult%
