Point 11.2.2(d) of the Annex to Commission Implementing Regulation (EU) 2024/2690 asks that access rights appropriately address third-party access, such as visitors, suppliers and service providers, in particular by limiting access rights in scope and in duration.

This test runs two built-in checks and requires both:

- [CISA.MS.AAD.8.1](https://maester.dev/docs/tests/CISA.MS.AAD.8.1), for the scope, reads the guest user access setting of Microsoft Entra ID. It passes when guests have limited access to the properties and memberships of directory objects, which is the default, or access restricted to their own directory objects.
- [CIS.M365.7.2.9](https://maester.dev/docs/tests/CIS.M365.7.2.9), for the duration, reads the SharePoint Online tenant setting that makes guest access to a site or OneDrive expire. It passes when expiration is required and set to 30 days, the lowest value the setting accepts (`Set-SPOTenant` takes 30 to 730 days).

The test fails when either check fails, even if the other one did not reach a verdict. Otherwise it ends in error when a check ended in error, and is skipped when a check did not reach a verdict, with the result of each check in the reason.

This test declares Microsoft Graph only, although CIS.M365.7.2.9 also needs SharePoint Online, unlike the other tests of the pack, which take the services of their checks. With both services declared, Maester would skip the test before it runs whenever SharePoint Online is not connected, and a failure of CISA.MS.AAD.8.1 would not show. Without SharePoint Online, CIS.M365.7.2.9 is skipped, so the test cannot pass, and a failure of CISA.MS.AAD.8.1 still fails it.

**What a pass supports.** By default, guests see limited directory information, and their access to SharePoint and OneDrive through sharing links or direct permissions ends unless it is renewed. This is technical evidence for 11.2.2(d) in that scope only. A guest can be given a directory role, which brings its permissions, and a site can override the tenant setting with its own guest expiry, even none (`Set-SPOSite -OverrideTenantExternalUserExpirationPolicy`): the checks read neither. Microsoft's support article [Manage guest expiration for a site](https://support.microsoft.com/en-us/office/manage-guest-expiration-for-a-site-25bee24f-42ad-4ee8-8402-4186eed74dea) says that turning the setting on sets no expiry on access granted before, that a guest who is a site admin keeps access while they are one, and that a guest whose site access expired can keep access through a team or a security group. Other ways in for third parties, such as cross-tenant access settings or member accounts created for suppliers, are not read. Identities and sign-ins outside this Microsoft Entra tenant, such as accounts in another identity provider or directory, are not read.

**What a fail means.** At least one check fails. CISA.MS.AAD.8.1 passes with the default setting, so a fail there means that guests have the same access as members, or that the check does not recognise the guest role the tenant returns. CIS.M365.7.2.9 expects 30 days: the Regulation sets no duration, and a tenant that turns expiration on at 60 days fails the check without being at odds with the text. Read the results of the checks under **What Maester found**.

#### Remediation action

Follow the remediation of [CISA.MS.AAD.8.1](https://maester.dev/docs/tests/CISA.MS.AAD.8.1) and of [CIS.M365.7.2.9](https://maester.dev/docs/tests/CIS.M365.7.2.9).

#### Related links

- [Commission Implementing Regulation (EU) 2024/2690, Annex, point 11.2.2](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj)

<!--- Results --->
%TestResult%
