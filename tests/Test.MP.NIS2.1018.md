This description applies to CIS Microsoft 365 v7. The pack checks the benchmark version and function name before using the result. If the ID has changed meaning in v8 or the mapping cannot be confirmed, the test is skipped.

Point 11.6.3 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities use, to the extent feasible, state-of-the-art authentication methods, in accordance with the associated assessed risk and the classification of the asset to be accessed, and unique authentication information.

This test runs the built-in check [CIS.M365.5.2.2.5](https://maester.dev/docs/tests/CIS.M365.5.2.2.5) and reports its verdict. That check reads the Conditional Access policies and passes when an enabled policy requires an authentication strength in all cloud apps for every one of the 15 directory roles listed in `MP.NIS2.1012`, Global Reader included. The strength must allow at least one of these combinations and nothing else: Windows Hello for Business or platform credential, passkey (FIDO2), such as a security key or a passkey in Microsoft Authenticator, certificate-based authentication (multifactor). The policy must have no application in its exclusion list, no excluded role other than the two directory synchronisation roles, no condition that narrows it, and no grant control that lets a user in without the strength. A policy that applies only to risky sign-ins or risky users is not counted, and neither is a policy for all users. Conditional Access needs Microsoft Entra ID P1.

**What a pass supports.** Unless the policy excludes them or an application filter leaves the app out, accounts that hold these roles must have used a phishing-resistant method to reach a cloud app. Microsoft recommends phishing-resistant methods as the most secure sign-in, so this is technical evidence for the state-of-the-art part of 11.6.3, for these accounts. Which other accounts need such methods follows from the entity's risk assessment and asset classification, which the check does not read. Microsoft documents that Conditional Access applies after the first sign-in step: a user can still enter a password, but must then use a method that the strength allows, unless a method used earlier already satisfies it. Not evaluated:

- the users, groups and guest or external user types that the policy excludes;
- an application filter, which can leave applications out of a policy for all cloud apps;
- roles other than these 15, and the roles that Conditional Access is not enforced for: Microsoft documents that it is enforced for built-in roles, and not for roles scoped to an administrative unit nor for custom roles;
- the unique authentication information that the point also asks for.

Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**What a fail means.** No enabled policy meets these conditions. Microsoft's article on phishing-resistant multifactor authentication for administrators lists 14 of these roles, without Global Reader, so a policy that follows it as it is fails the check. Seen in a live tenant used as a lab, the built-in **Phishing-resistant MFA** strength allows exactly these three combinations. Microsoft documents that it updates built-in strengths when new methods become available: if it adds one to this strength, a policy that uses it fails the check until the check is updated. Read the check's own result under **What Maester found**.

**What to keep.** A download of the sign-in logs, in the Microsoft Entra admin center under Entra ID > Monitoring & health > Sign-in logs > Download, shows for each sign-in which Conditional Access policies applied, which the check does not read. Choose JSON to keep the results of report-only policies too.

#### Remediation action

Follow the remediation of [CIS.M365.5.2.2.5](https://maester.dev/docs/tests/CIS.M365.5.2.2.5). Make sure that each administrator has registered a phishing-resistant method before the policy applies to them, and keep emergency access accounts excluded, as its page says.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.6.3](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Conditional Access authentication strengths (Microsoft Entra ID)](https://learn.microsoft.com/entra/identity/authentication/concept-authentication-strengths)
- [Require phishing-resistant multifactor authentication for administrators (Microsoft Entra ID)](https://learn.microsoft.com/entra/identity/conditional-access/policy-admin-phish-resistant-mfa)
- [Microsoft Entra authentication overview](https://learn.microsoft.com/entra/identity/authentication/overview-authentication)

<!--- Results --->
%TestResult%
