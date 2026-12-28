Point 3.3.1 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities put in place a simple mechanism allowing their employees, suppliers, and customers to report suspicious events.

The test reads the **Global** Teams messaging policy and the Exchange Online report submission policy. It runs [CIS.M365.8.6.1](https://maester.dev/docs/tests/CIS.M365.8.6.1) on CIS Microsoft 365 v7 and v8. An unconfirmed mapping skips the test before either service is queried.

**What the test requires.** Global must allow employee reporting (`AllowSecurityEndUserReporting`). Teams must use a custom destination (`ReportChatMessageToCustomizedAddressEnabled`). Sending Teams reports to Microsoft (`ReportChatMessageEnabled`) fails the check in every version. Outlook needs custom destinations for junk, legitimate mail and phishing reports.

The table shows each setting and its status. The pack replaces each address with “address set”, including in the expected values on rc04. Missing values remain visible.

- **Maester 3.0.0, CIS v7** checks the three Outlook switches and addresses. It does not read the Teams address, compare destinations or check Outlook copies to Microsoft. Some missing switches can go undetected.
- **Maester 3.1.0-rc04, CIS v7** requires one shared address across all four report types and no copies to Microsoft from either service.
- **CIS v8** checks Teams, including at least one non-blank address. After a Teams pass the pack reads the same first submission policy from Maester's cache. It requires `ReportJunkToCustomizedAddress`, `ReportNotJunkToCustomizedAddress` and `ReportPhishToCustomizedAddress` to be true and at least one non-blank address in each matching list. Different destinations, multiple Teams addresses and Outlook copies to Microsoft (`EnableReportToMicrosoft`) are reported for information. If the cached policy lacks a required Outlook setting, the result is `Error` unless another setting establishes a failure.

**What a pass supports.** The settings cover employee reporting in Teams and Outlook. The test does not check mailbox ownership, routing, delivery or reporting channels for suppliers and customers. A disabled routing rule can prevent delivery.

**What a fail means.** A required setting or destination does not meet the criteria for this build. A Teams failure in v8 ends the check before the additional Outlook evaluation. A missing prerequisite or denied access can skip the test. With licence checks enabled and known licences, rc04 and v8 require either `ATP_ENTERPRISE` or `DEFENDER_XDR`. Maester 3.0.0 declares no licence for this check.

**What to keep.** Retain the reporting settings and evidence of delivery from each channel.

#### Remediation action

Review Global in Teams and the user reported settings in Microsoft Defender. Enable custom reporting for Teams and each Outlook category. Check that the selected mailboxes receive reports, review any copies to Microsoft and test routing for each channel.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 3.3.1](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
