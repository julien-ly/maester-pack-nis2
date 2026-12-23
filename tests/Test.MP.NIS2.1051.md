This description applies to CIS Microsoft 365 v7. The pack checks the benchmark version and function name before using the result. If the ID has changed meaning in v8 or the mapping cannot be confirmed, the test is skipped.

Point 3.3.1 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities put in place a simple mechanism allowing their employees, suppliers, and customers to report suspicious events.

This test runs [CIS.M365.8.6.1](https://maester.dev/docs/tests/CIS.M365.8.6.1). It reads only the Global Teams messaging policy for `AllowSecurityEndUserReporting`. The report submission policy must enable custom destinations for junk, legitimate mail, phishing and Teams reports. Sending Teams reports to Microsoft (`ReportChatMessageEnabled`) fails the check in both versions.

- Maester 3.0.0 checks that the three Outlook addresses are populated. For Teams it checks `ReportChatMessageToCustomizedAddressEnabled` without reading the address. It does not compare the destinations or check whether Outlook reports also go to Microsoft.
- Maester 3.1.0-rc04 requires the same single mailbox address for all four report types, including `ReportChatMessageAddresses`. It also requires `EnableReportToMicrosoft` to be false for Outlook.

The test follows the verdict of the check. A missing licence or connection can leave the test without a verdict.

**What a pass supports.** The policy enables custom destinations for employee reports in Outlook and Teams. Neither version checks the routing rule or delivery. A disabled routing rule can prevent delivery.

**What a fail means.** A setting in the global Teams messaging policy or submission policy fails the CIS v7 check.

#### Remediation action

Follow the remediation of [CIS.M365.8.6.1](https://maester.dev/docs/tests/CIS.M365.8.6.1).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 3.3.1](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [CIS.M365.8.6.1 on maester.dev](https://maester.dev/docs/tests/CIS.M365.8.6.1)

<!--- Results --->
%TestResult%
