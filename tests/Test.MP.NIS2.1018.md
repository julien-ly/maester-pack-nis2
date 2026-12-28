Point 11.6.3 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities use, to the extent feasible, state-of-the-art authentication methods, in accordance with the associated assessed risk and the classification of the asset to be accessed, and unique authentication information.

The pack runs [CIS.M365.5.2.2.5](https://maester.dev/docs/tests/CIS.M365.5.2.2.5) on CIS Microsoft 365 v7 and v8. It skips an unconfirmed mapping. One enabled Conditional Access policy must require a phishing-resistant authentication strength for all cloud apps. No alternative grant may bypass the strength. Only the two directory synchronisation roles may be excluded. Conditions on platforms, locations, devices, client types, risk or authentication flows must leave the scope unrestricted. Microsoft Entra ID P1 is required.

**Which administrators count?**

- **CIS v7** requires explicit inclusion of the 15 roles listed in `MP.NIS2.1012`, including Global Reader. It does not read assignments. Any named app exclusion disqualifies the policy. Application filters are outside the check.
- **CIS v8** uses the directory role assignments Maester can read for users and groups, excluding the two synchronisation roles. A built-in role assigned at tenant scope must be explicitly included. For a custom or scoped role, the policy can cover its holder directly, through **All users**, or, for a user, through transitive membership of an included group. A group that holds a role can itself be included. Maester does not expand every such group into individual accounts. Assignments with an unknown principal type can be absent from this scope.

With Entra ID P2 or Governance, v8 checks assigned and eligible roles. Without those licences, or when Privileged Identity Management explicitly reports a missing licence, the report covers active assignments only. A general access denial skips the test. An empty administrator scope also gives `Skipped`.

**Which strengths count?** In v7 the strength must list at least one of Windows Hello for Business, FIDO2 or multifactor certificate-based authentication, with no other combinations. In v8 that rule applies to custom strengths. The built-in **Phishing-resistant MFA** strength qualifies by ID.

**What a pass supports.** The policy requires a state-of-the-art method for the scope above in this Microsoft Entra tenant. The check does not establish effective protection for each person. Exclusions of users, groups, guests or external users do not change the result. Asset classification, risk assessment and unique authentication information remain outside the check.

**When to investigate.** In v8, if every otherwise qualifying policy excludes an app by ID or by an exclusion filter with a rule, or leaves a holder unconfirmed, review the result. A group that cannot be read can leave membership uncertain. A group that is not found counts as empty.

**What a fail means.** No single policy in the available inventory qualifies. **All users** alone cannot replace explicit role targeting in v7 or for tenant-wide built-in assignments in v8. If Maester warns that it could not read policy plans, the result covers standalone policies only.

**What to keep.** Export sign-in logs as JSON from **Entra ID > Monitoring & health > Sign-in logs**. They show which policies applied to each sign-in and include report-only results.

#### Remediation action

Check the roles and holders for the installed CIS edition and review any excluded apps and unconfirmed group memberships. Confirm that administrators have registered a suitable method and that emergency access works before enabling the policy.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.6.3](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Conditional Access authentication strengths (Microsoft Entra ID)](https://learn.microsoft.com/entra/identity/authentication/concept-authentication-strengths)
- [Require phishing-resistant multifactor authentication for administrators (Microsoft Entra ID)](https://learn.microsoft.com/entra/identity/conditional-access/policy-admin-phish-resistant-mfa)
- [Microsoft Entra authentication overview](https://learn.microsoft.com/entra/identity/authentication/overview-authentication)

<!--- Results --->
%TestResult%
