Point 11.3.2(a) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the policies for privileged accounts and system administration accounts establish strong identification, authentication such as multi-factor authentication, and authorisation procedures for these accounts.

On CIS Microsoft 365 v7 and v8, the pack reads Conditional Access policies directly through Maester. It uses CIS 5.2.2.1 to identify the catalogue only. An unconfirmed mapping skips the test. Microsoft Entra ID P1 is required.

**Which accounts count?** One enabled policy must target **All users** or explicitly include all 15 of the following role templates. The pack checks their IDs even if a role has no current holder.

- Application Administrator, Authentication Administrator, Billing Administrator, Cloud Application Administrator and Conditional Access Administrator
- Exchange Administrator, Global Administrator, Global Reader, Helpdesk Administrator and Password Administrator
- Privileged Authentication Administrator, Privileged Role Administrator, Security Administrator, SharePoint Administrator and User Administrator

The same policy must require multifactor authentication (MFA) or an authentication strength for all cloud apps. All grant controls must apply together. Any named app exclusion rules it out, including Microsoft Rights Management Services. Only the two directory synchronisation roles may be excluded, even under **All users**. Conditions on platforms, locations, devices, client types, risk or authentication flows must leave the scope unrestricted.

**What a pass supports.** This is evidence for the authentication part of point 11.3.2(a) in this Microsoft Entra tenant. The pack does not read role assignments, identification or authorisation procedures. It ignores application filters and exclusions of users, groups, guests or external users. Review those exceptions and the methods allowed by any custom strength. A strength ID alone does not establish that it satisfies the MFA claim.

**What a fail means.** No single policy in the available inventory meets the criteria. A roles-only policy missing Global Reader falls short, even if another policy covers that role. If Maester warns that it could not read policy plans, the result covers standalone policies only.

**What to keep.** Export sign-in logs as JSON from **Entra ID > Monitoring & health > Sign-in logs**. They show which policies applied to each sign-in and include report-only results.

#### Remediation action

Review the target population and grant controls. A qualifying all-users policy is sufficient. For a roles-only policy, check all 15 roles including Global Reader. Test the scope in report-only mode and verify emergency access before enabling changes.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.3.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Require multifactor authentication for administrators (Microsoft Entra ID)](https://learn.microsoft.com/entra/identity/conditional-access/policy-old-require-mfa-admin)

<!--- Results --->
%TestResult%
