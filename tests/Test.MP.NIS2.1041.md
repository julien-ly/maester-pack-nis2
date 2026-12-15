Point 12.2.2(c) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities provide in their asset handling policy that transfers take place in a secure manner, according to the type of asset.

This test runs two built-in checks and requires all of them:

- [CIS.M365.3.2.1](https://maester.dev/docs/tests/CIS.M365.3.2.1) passes when at least one data loss prevention policy that is not a Copilot policy is in enforcement mode (`Enable`);
- [CIS.M365.3.2.2](https://maester.dev/docs/tests/CIS.M365.3.2.2) passes when at least one of them covers Microsoft Teams for all accounts, with no exception and no administrative unit scope, and is in enforcement mode.

The test fails when one check fails, even if another one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason. Data loss prevention needs a licence that includes it, such as Microsoft 365 E3 for Exchange, SharePoint and OneDrive, or E5 for Teams chats and channels.

**What a pass supports.** Rules apply to the sharing of sensitive information in Microsoft 365, Teams included. Not what the policies protect, nor transfers outside Microsoft 365. This is technical evidence for 12.2.2(c), within that scope. Systems and services outside this Microsoft 365 tenant are not read.

**Interpretation.** The point asks the asset handling policy to provide that transfers take place securely, according to the type of asset. The checks show that rules on the sharing of sensitive information are on: reading them as evidence for 12.2.2(c) is ours.

**What a fail means.** No data loss prevention policy is in enforcement mode, or none covers Teams for all accounts: a policy in test mode, with a Teams exception or scoped to an administrative unit does not count. Read the results of the checks under **What Maester found**.

#### Remediation action

Follow the remediation of [CIS.M365.3.2.1](https://maester.dev/docs/tests/CIS.M365.3.2.1) and [CIS.M365.3.2.2](https://maester.dev/docs/tests/CIS.M365.3.2.2).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 12.2.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [CIS.M365.3.2.1 on maester.dev](https://maester.dev/docs/tests/CIS.M365.3.2.1)
- [CIS.M365.3.2.2 on maester.dev](https://maester.dev/docs/tests/CIS.M365.3.2.2)

<!--- Results --->
%TestResult%
