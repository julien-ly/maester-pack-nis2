Point 11.2.2(a) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that the relevant entities assign and revoke access rights based on the principles of need-to-know, least privilege and separation of duties.

This test runs the built-in check [EIDSCA.AP08](https://maester.dev/docs/tests/EIDSCA.AP08) and reports its verdict. That check reads the app consent policies that let users consent to applications on their own behalf (the `ManagePermissionGrantsForSelf.*` entries of `permissionGrantPolicyIdsAssignedToDefaultUserRole`):

- it passes when there is none, or only `microsoft-user-default-low`, `microsoft-user-default-recommended` or both;
- it fails when `microsoft-user-default-legacy`, which lets users consent to any permission that does not need an administrator, is assigned;
- it is skipped when Microsoft Graph returns no such list, or when any other policy is assigned, such as a custom policy or the mail client policy `microsoft-user-default-allow-consent-apps`, as such a policy needs a manual review, unless the legacy policy is also assigned. The test is then skipped too, with the check's reason. A request that fails ends the test in error.

**Skipped in Microsoft's default configuration.** Microsoft documents that **Let Microsoft manage your consent settings** (`microsoft-user-default-recommended`) is the default for a new tenant, and that the mail client policy, which lets users consent for a few popular mail apps to the permissions that the recommended policy excepts, those on files, sites and chats included, is enabled by default. With both assigned, the check is skipped. Seen in a live tenant used as a lab, with Maester 3.0.0, through the options of the Microsoft Entra admin center:

- **Do not allow user consent** removes both `ManagePermissionGrantsForSelf.*` entries, and the check passes;
- **Allow user consent for apps from verified publishers, for selected permissions** assigns `microsoft-user-default-low`, and the check passes;
- **Let Microsoft manage your consent settings** assigns `microsoft-user-default-recommended` and, with the mail client option selected, which it is when the setting is chosen again, the mail client policy as well: the check is skipped;
- the same setting with the mail client option cleared leaves only `microsoft-user-default-recommended` assigned, and the check passes. It is the smallest change from the default that makes the check pass.

None of these options changed the policies for resource-specific consent (`ManagePermissionGrantsForOwnedResource.*`), which the check does not read.

**What a pass supports.** Users cannot consent to applications on their own behalf, or only within the low-risk or the recommended policy. This is technical evidence for the least privilege part of 11.2.2(a), for the access rights that users can give applications. The recommended policy is managed by Microsoft and follows its recommendations, so a pass does not stand for a fixed set of permissions: Microsoft documents that it currently lets users consent to any delegated permission that users can consent to, except a list of named permissions on files, sites, mail, calendars, chats, online meetings, contacts, tasks and people in Microsoft Graph, and four protocol permissions of Exchange Online. A permission that the list does not name is not excepted. Microsoft also documents that a change to these settings only affects future consent: grants given before remain, and the check does not read them. Nor does it read the consent that a role, such as Application Developer, allows. Point 11.2.2(a) has a second test in this pack, `MP.NIS2.1007`, for the registration of applications. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**Interpretation.** The point asks that access rights be assigned on the principles of need-to-know, least privilege and separation of duties; the check reads what users may let applications do on their behalf. Reading user consent to applications as an assignment of access rights is ours.

**What a fail means.** The legacy policy is assigned: users can consent to any permission that does not need an administrator. Read the check's own result under **What Maester found**.

#### Remediation action

Follow the remediation of [EIDSCA.AP08](https://maester.dev/docs/tests/EIDSCA.AP08). To keep the setting that Microsoft manages, clear the mail client option under **Let Microsoft manage your consent settings**. See [Configure how users consent to applications](https://learn.microsoft.com/entra/identity/enterprise-apps/configure-user-consent).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.2.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)
- [Manage app consent policies (Microsoft Entra ID)](https://learn.microsoft.com/entra/identity/enterprise-apps/manage-app-consent-policies)

<!--- Results --->
%TestResult%
