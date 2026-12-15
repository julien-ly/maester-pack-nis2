Point 6.9.1 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities protect their network and information systems against malicious and unauthorised software.

This test runs one built-in check, [CIS.M365.7.3.1](https://maester.dev/docs/tests/CIS.M365.7.3.1), which passes when the SharePoint Online tenant setting `DisallowInfectedFileDownload` is on.

The test takes the verdict of the check: it is skipped when the check does not reach a verdict, such as for a missing licence or connection, and ends in error when the check does.

**What a pass supports.** Files found malicious in SharePoint and OneDrive stay blocked for download. Their detection is read by `MP.NIS2.1033`, through Safe Attachments. This is technical evidence for 6.9.1, within that scope. Systems and services outside this Microsoft 365 tenant are not read.

**What a fail means.** Users can download files found infected. Read the results of the check under **What Maester found**.

#### Remediation action

Follow the remediation of [CIS.M365.7.3.1](https://maester.dev/docs/tests/CIS.M365.7.3.1).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 6.9.1](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [CIS.M365.7.3.1 on maester.dev](https://maester.dev/docs/tests/CIS.M365.7.3.1)

<!--- Results --->
%TestResult%
