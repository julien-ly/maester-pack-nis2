Point 11.6.1 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities implement secure authentication procedures and technologies based on access restrictions and the policy on access control.

This test runs the built-in check [CIS.M365.5.2.2.3](https://maester.dev/docs/tests/CIS.M365.5.2.2.3) and reports its verdict. That check reads the Conditional Access policies and passes when an enabled policy:

- applies to all users and all cloud apps;
- selects both **Exchange ActiveSync clients** and **Other clients** as client apps;
- blocks access, with no other grant control;
- has no excluded role other than the two directory synchronisation roles, and none of these conditions narrows it: platforms, locations, device filter, risk levels or authentication flows.

Conditional Access needs Microsoft Entra ID P1. The CIS v7 check ignores application exclusions. In CIS v8, a policy that excludes applications by ID or by a filter in exclude mode does not qualify. Another policy can still meet the conditions.

**What a pass supports.** Sign-ins from legacy authentication clients are blocked for the users and applications the policy covers. Microsoft documents legacy authentication as the requests made by clients that don't use modern authentication, such as Office 2010, and by older mail protocols such as IMAP, SMTP or POP3, and notes that it doesn't support multifactor authentication. Microsoft also documents that IMAP and POP clients connect to Exchange Online with OAuth 2.0, which is modern authentication: the name of a protocol does not by itself make a sign-in legacy authentication. This is technical evidence for 11.6.1, for sign-ins to Microsoft Entra ID only: authentication technologies that cannot do multifactor authentication are refused. User and group exclusions and the types of guests and external users excluded do not affect the verdict. A pass does not show the procedures and the access control policy that the point refers to. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**What a fail means.** No enabled policy meets these conditions. A tenant that blocks legacy authentication in another way fails the check and can still meet the point: Microsoft documents that security defaults block all authentication requests made by an older protocol. Read the check's own result under **What Maester found**.

**What to keep.** A download of the sign-in logs, in the Microsoft Entra admin center under Entra ID > Monitoring & health > Sign-in logs > Download, shows for each sign-in which Conditional Access policies applied, which the check does not read. Choose JSON to keep the results of report-only policies too.

#### Remediation action

Follow the remediation of [CIS.M365.5.2.2.3](https://maester.dev/docs/tests/CIS.M365.5.2.2.3), after reading the sign-in logs for legacy authentication, as its page says.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.6.1](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Block legacy authentication with Conditional Access (Microsoft Entra ID)](https://learn.microsoft.com/entra/identity/conditional-access/policy-block-legacy-authentication)
- [Security defaults in Microsoft Entra ID](https://learn.microsoft.com/entra/fundamentals/security-defaults)
- [POP3 and IMAP4 in Exchange Online](https://learn.microsoft.com/exchange/clients-and-mobile-in-exchange-online/pop3-and-imap4/pop3-and-imap4)

<!--- Results --->
%TestResult%
