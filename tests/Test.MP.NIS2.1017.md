This description applies to CIS Microsoft 365 v7. The pack checks the benchmark version and function name before using the result. If the ID has changed meaning in v8 or the mapping cannot be confirmed, the test is skipped.

Point 11.6.2(c) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities require the change of authentication credentials initially, at predefined intervals and upon suspicion that the credentials were compromised.

This test runs the built-in check [CIS.M365.5.2.2.6](https://maester.dev/docs/tests/CIS.M365.5.2.2.6) and reports its verdict. That check reads the Conditional Access policies that use the user risk condition and passes when an enabled one:

- applies to all users and all cloud apps, and includes the high user risk level;
- requires a password change and multifactor authentication, or an authentication strength, all of them together;
- sets the sign-in frequency to every time;
- has no excluded role other than the two directory synchronisation roles, and none of these conditions narrows it: platforms, locations, device filter, client app types, sign-in or insider risk levels, or authentication flows.

Risk-based Conditional Access needs Microsoft Entra ID P2.

**Risk remediation fails the check.** For high user risk, Microsoft recommends the **Require risk remediation** grant control, whose remediation depends on the user's authentication method and on the risk detected: a secure password change after multifactor authentication, a revocation of the user's sessions followed by a new sign-in, or the disabling of a device that an attacker added. Selecting it also applies an authentication strength and a sign-in frequency of every time. The check expects the password change control (`passwordChange`), so a policy that requires risk remediation (`riskRemediation`) fails it for that reason alone. Seen in a live tenant used as a lab, with Maester 3.0.0: the result lists **Password change required** as the only failed condition of such a policy. The check passes when one policy meets its conditions, even if another policy requires risk remediation or blocks access for the same users: Microsoft documents that, for a user covered by several of these policies, risk remediation takes precedence over a password change, and blocking over both.

**What a pass supports.** When Microsoft Entra ID Protection rates a user at high risk, for instance after a leaked credential is found, the user must complete multifactor authentication and change their password before going on, unless another policy that applies to them requires risk remediation or blocks access, which takes precedence. This is technical evidence for the part of 11.6.2(c) on suspicion of compromise, for the passwords of Microsoft Entra accounts. Microsoft documents that users must be registered for multifactor authentication before they can remediate, and that hybrid users synchronised from an on-premises directory need password writeback: the check reads neither. Not evaluated either: the users, groups and guest or external user types that the policy excludes, the applications it excludes, by list or by filter, the medium and low risk levels, and how the risk is detected. The initial change and the change at predefined intervals, the other parts of the point, are not read. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**What a fail means.** No enabled policy meets these conditions, which includes a policy that requires risk remediation rather than a password change. Read the check's own result under **What Maester found**.

**What to keep.** A download of the sign-in logs, in the Microsoft Entra admin center under Entra ID > Monitoring & health > Sign-in logs > Download, shows for each sign-in which Conditional Access policies applied, which the check does not read. Choose JSON to keep the results of report-only policies too.

#### Remediation action

Follow the remediation of [CIS.M365.5.2.2.6](https://maester.dev/docs/tests/CIS.M365.5.2.2.6), or keep a policy that requires risk remediation and record why this test fails. See [Configure and enable risk policies](https://learn.microsoft.com/entra/id-protection/howto-identity-protection-configure-risk-policies).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.6.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Risk-based access policies, Require risk remediation (Microsoft Entra ID Protection)](https://learn.microsoft.com/entra/id-protection/concept-identity-protection-policies#require-risk-remediation-control)

<!--- Results --->
%TestResult%
