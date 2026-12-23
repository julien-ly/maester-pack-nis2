Point 11.4.2(c) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities protect access to system administration systems through authentication and encryption.

This test runs the built-in check [MT.1008](https://maester.dev/docs/tests/MT.1008) and reports its verdict. That check reads the enabled Conditional Access policies, leaves out those that respond to user or sign-in risk or that require a password change or risk remediation, and passes when one:

- has multifactor authentication among its grant controls, or an authentication strength whose `requirementsSatisfied` includes multifactor authentication;
- applies to all users, or to every one of the 14 directory roles listed in `MP.NIS2.1013`;
- targets the Windows Azure Service Management API, the Microsoft Admin Portals or all cloud apps.

Conditional Access needs Microsoft Entra ID P1.

The test first reads Conditional Access policies. A refusal skips the test. Other errors stop the check.

**What a pass supports.** Unless the policy excludes them or offers another control as an alternative, sign-ins to the services that the policy targets require multifactor authentication. Microsoft documents that the Windows Azure Service Management API covers Azure Resource Manager and the Azure portal, which also covers the Microsoft Entra admin center, and through them tools such as Azure PowerShell and Azure CLI, but not Microsoft Graph PowerShell nor Azure DevOps; and that the Microsoft Admin Portals are the Exchange admin center, the Azure portal, the Microsoft Office 365 portal and the Microsoft 365 security and compliance center. This is technical evidence for the authentication part of 11.4.2(c), for these administration systems. Not evaluated:

- the users, groups, roles and guest or external user types that the policy excludes, and the applications it excludes, by list or by filter, when it includes all cloud apps;
- the conditions of the policy, such as platforms or locations;
- how its grant controls combine: a policy that accepts multifactor authentication or another control, such as a compliant device, passes.

Encryption, the other part of the point, is not read. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**What a fail means.** No enabled policy meets these conditions. The check expects multifactor authentication, which goes beyond the wording of the point: where these sign-ins take a password only, the check fails, and access to these systems is still authenticated. Read the check's own result under **What Maester found**.

**What to keep.** A download of the sign-in logs, in the Microsoft Entra admin center under Entra ID > Monitoring & health > Sign-in logs > Download, shows for each sign-in which Conditional Access policies applied, which the check does not read. Choose JSON to keep the results of report-only policies too.

#### Remediation action

Follow Microsoft's article [Require MFA for Azure management](https://learn.microsoft.com/entra/identity/conditional-access/policy-old-require-mfa-azure-mgmt): the page of [MT.1008](https://maester.dev/docs/tests/MT.1008) gives no steps of its own.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.4.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Conditional Access: Target resources (Microsoft Entra ID)](https://learn.microsoft.com/entra/identity/conditional-access/concept-conditional-access-cloud-apps)

<!--- Results --->
%TestResult%
