Point 11.2.2(d) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that access rights appropriately address third-party access, such as visitors, suppliers and service providers, in particular by limiting access rights in scope and in duration.

This test runs two built-in checks and requires both:

- [CISA.MS.AAD.8.1](https://maester.dev/docs/tests/CISA.MS.AAD.8.1), for the scope, reads the guest user access setting of Microsoft Entra ID. It passes when guests have limited access to the properties and memberships of directory objects, which is the default, or access restricted to their own directory objects.
- For the duration, the test uses `CIS.M365.7.2.9` in CIS v7 or `CIS.M365.7.2.8` in CIS v8. The check reads the SharePoint Online tenant setting for guest access to sites and OneDrive. Expiration must be enabled and set to 30 days, the lowest value the setting accepts (`Set-SPOTenant` takes 30 to 730 days).

The test fails when either check fails, even if the other one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason.

The test declares Microsoft Graph only. Declaring SharePoint Online as well would hide a failure of CISA.MS.AAD.8.1 when SharePoint Online is not connected. Without that connection, Maester skips the expiration check. The test cannot pass, but a failure of CISA.MS.AAD.8.1 still fails it.

**What a pass supports.** By default, guests see limited directory information, and their access to SharePoint and OneDrive through sharing links or direct permissions ends unless it is renewed. This is technical evidence for 11.2.2(d) in that scope only. A guest can be given a directory role, which brings its permissions, and a site can override the tenant setting with its own guest expiry, even none (`Set-SPOSite -OverrideTenantExternalUserExpirationPolicy`): the checks read neither. Microsoft's support article [Manage guest expiration for a site](https://support.microsoft.com/en-us/office/manage-guest-expiration-for-a-site-25bee24f-42ad-4ee8-8402-4186eed74dea) says that turning the setting on sets no expiry on access granted before, that a guest who is a site admin keeps access while they are one, and that a guest whose site access expired can keep access through a team or a security group. Other ways in for third parties, such as cross-tenant access settings or member accounts created for suppliers, are not read. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**What a fail means.** At least one check fails. CISA.MS.AAD.8.1 passes with the default setting, so a fail there means that guests have the same access as members, or that the check does not recognise the guest role the tenant returns. The expiration check expects 30 days. The Regulation sets no duration, so a tenant that turns expiration on at 60 days fails the check without being at odds with the text. Read the results of the checks under **What Maester found**.

#### Remediation action

Follow the remediation of [CISA.MS.AAD.8.1](https://maester.dev/docs/tests/CISA.MS.AAD.8.1) and the guest access expiration check shown under **What Maester found**. In the SharePoint Online tenant settings, require guest access to expire after 30 days.

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.2.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
