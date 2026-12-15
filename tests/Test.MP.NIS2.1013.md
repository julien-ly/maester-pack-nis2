Point 11.4.1 of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities restrict and control the use of system administration systems in accordance with the access control policy referred to in point 11.1.

This test runs the built-in check [MT.1014](https://maester.dev/docs/tests/MT.1014) and reports its verdict. That check reads the enabled Conditional Access policies and passes when one:

- requires a device marked as compliant or a Microsoft Entra hybrid joined device: when the policy also has another built-in grant control, such as **Require multifactor authentication**, all its controls must be required, not offered as alternatives. An authentication strength, terms of use or a custom control is not counted: a policy that accepts one of them or a compliant device passes;
- applies to all users, or to every one of 14 directory roles: Global Administrator, Application Administrator, Authentication Administrator, Billing Administrator, Cloud Application Administrator, Conditional Access Administrator, Exchange Administrator, Helpdesk Administrator, Password Administrator, Privileged Authentication Administrator, Privileged Role Administrator, Security Administrator, SharePoint Administrator and User Administrator, and excludes none of these roles;
- includes all cloud apps.

Conditional Access needs Microsoft Entra ID P1.

**What a pass supports.** Unless the policy excludes them or offers an alternative that the check does not count, accounts that hold these roles can sign in to Microsoft Entra cloud apps, the admin portals included, only from a device marked as compliant or Microsoft Entra hybrid joined. This is technical evidence for the restriction part of 11.4.1, for these sign-ins only. A compliant or hybrid joined device is not necessarily a workstation dedicated to administration. What makes a device compliant is set in Microsoft Intune, or in a device compliance partner integrated with it, which the check does not read, and Microsoft documents that cross-tenant access settings can trust the compliant or hybrid joined devices of a guest's home organisation. Not evaluated:

- the users, groups and guest or external user types that the policy excludes;
- the conditions of the policy: a policy limited to one platform, or to sign-ins from some locations, passes;
- the applications that the policy excludes, by list or by filter, as long as it includes all cloud apps;
- an authentication strength, terms of use or a custom control offered as an alternative to the device;
- for a policy that targets roles rather than all users, roles other than these 14, such as Global Reader, and the role assignments that such a policy does not apply to: Microsoft documents that Conditional Access is enforced for built-in roles, and not for roles scoped to an administrative unit nor for custom roles.

Nor does a pass show how the use of these systems is controlled, or administration systems outside Microsoft Entra ID, such as those of an on-premises directory. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**Interpretation.** The point names system administration systems; the check reads the devices that these roles must sign in from. Reading those devices as the administration systems of the point is ours: an entity can use other systems for administration.

**What a fail means.** No enabled policy meets these conditions. Read the check's own result under **What Maester found**.

**What to keep.** A download of the sign-in logs, in the Microsoft Entra admin center under Entra ID > Monitoring & health > Sign-in logs > Download, shows for each sign-in which Conditional Access policies applied, which the check does not read. Choose JSON to keep the results of report-only policies too.

#### Remediation action

Follow Microsoft's article [Require compliant device or Microsoft Entra hybrid joined device for administrators](https://learn.microsoft.com/entra/identity/conditional-access/policy-alt-admin-device-compliand-hybrid): the page of [MT.1014](https://maester.dev/docs/tests/MT.1014) gives no steps of its own.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.4.1](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
