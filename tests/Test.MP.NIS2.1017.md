Point 11.6.2(c) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities require the change of authentication credentials initially, at predefined intervals and upon suspicion that the credentials were compromised.

The pack checks for a password change when **high user risk points to a compromised password**. On CIS Microsoft 365 v7 and v8 it reads Conditional Access policies directly through Maester. CIS 5.2.2.6 identifies the catalogue only. An unconfirmed mapping skips the test. Risk-based Conditional Access requires Microsoft Entra ID P2.

One enabled policy must target **All users** and **All cloud apps**, include **High** user risk and set sign-in frequency to **Every time**. Medium or low risk may also be selected. Sign-in risk alone does not qualify. Only the two directory synchronisation roles may be excluded. Other conditions must leave the scope unrestricted.

**Either configuration can pass.** Require all selected grant controls together (`AND`) in the same policy.

- **Require password change** with multifactor authentication (MFA) or an authentication strength.
- **Require risk remediation** with a built-in strength of Multifactor authentication, Passwordless MFA or Phishing-resistant MFA. Combining this control with a separate MFA grant or password change in the same policy does not qualify.

**What a pass supports.** The policy addresses suspected password compromise in this Microsoft Entra tenant. If the risk indicates password compromise, remediation requires a password change. For risk unrelated to a password, sessions are revoked without changing a credential. Risk remediation does not support guests or external users. If separate policies apply, risk remediation takes precedence over password change and a block takes precedence over both.

The test does not check effective access, actual changes, MFA registration, password writeback, user or group exclusions, guest or external user exclusions, initial changes or changes at predefined intervals.

**When to investigate.** If no complete policy qualifies, a named app exclusion or an exclusion filter with a rule on an otherwise qualifying policy calls for review. So does an unresolved grant control that could change the result. Maester 3.0.0 can return `unknownFutureValue` for newer controls. The pack does not assume this means risk remediation.

**What a fail means.** No policy in the available inventory met either set of requirements. The pack cannot combine grants from separate policies. If Maester warns that it could not read policy plans, the result covers standalone policies only.

**What to keep.** Export sign-in logs as JSON from **Entra ID > Monitoring & health > Sign-in logs**. They show which policies applied to each sign-in and include report-only results.

#### Remediation action

Review [Configure and enable risk policies](https://learn.microsoft.com/entra/id-protection/howto-identity-protection-configure-risk-policies). Check the user risk condition, grants, frequency and app exclusions in a single policy. Confirm MFA registration and, for synchronised accounts, password writeback. Check the treatment of guests, external users and overlapping policies before enabling changes.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.6.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Risk-based access policies, Require risk remediation (Microsoft Entra ID Protection)](https://learn.microsoft.com/entra/id-protection/concept-identity-protection-policies#require-risk-remediation-control)

<!--- Results --->
%TestResult%
