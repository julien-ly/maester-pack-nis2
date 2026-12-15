function Test-MtNis2UnneededSignInPathsBlocked {
    <#
    .SYNOPSIS
    Runs CIS.M365.5.2.2.3, CIS.M365.5.2.2.12 and MT.1185 as technical evidence for point 6.7.2(f) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 6.7.2(f) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities explicitly
    forbid or deactivate unneeded connections and services. This test requires all of its checks. `CIS.M365.5.2.2.3`
    passes when an enabled Conditional Access policy blocks both Exchange ActiveSync and other legacy clients for
    all users and all cloud apps, with no narrowing condition, as for `MP.NIS2.1016`; `CIS.M365.5.2.2.12`, when one
    blocks the device code flow in the same way; `MT.1185`, when the authorization policy blocks the MSOnline
    PowerShell module (`blockMsolPowerShell`). Three ways to sign in that most entities do not need are blocked by
    what the policies require. The Conditional Access checks do not read what the policies exclude: users, groups,
    guests and, for policies on all cloud apps, applications. `CISA.MS.AAD.1.1`, left out as a duplicate, accepts
    two separate policies for Exchange ActiveSync and other legacy clients and ignores narrowing conditions;
    `CIS.M365.5.2.2.3` wants one policy that covers both, with no narrowing condition. `MT.1052`, also left out,
    accepts a policy that requires a compliant or domain joined device for the device code flow; `CIS.M365.5.2.2.12`
    wants a block. The point leaves to the entity which connections it does not need. The checks read three that a
    reference baseline, the CIS benchmark, names: reading that list in place of the entity's decision is ours. An
    entity that needs the device code flow for some devices fails the test and can still meet the point.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1029',
        Title = 'Legacy authentication, the device code flow and the MSOnline PowerShell module are blocked (6.7.2(f))',
        Product = 'entra',
        Feature = 'conditional-access',
        Area = 'authentication',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Medium',
        ImplementationCost = 'Medium',
        Mitre = ('T1078.004', 'T1110.003', 'T1528', 'T1566', 'T1059.009'),
        Control = ('eu-2024-2690:6.7.2(f)'),
        Service = 'Graph',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.5.2.2.3', 'CIS.M365.5.2.2.12', 'MT.1185' -Reading 'A pass supports point 6.7.2(f) for three ways to sign in to Microsoft Entra ID: legacy authentication, the device code flow and the MSOnline PowerShell module are blocked.'
}
