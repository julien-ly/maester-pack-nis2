function Test-MtNis2UnneededSignInPathsBlocked {
    <#
    .SYNOPSIS
    Runs CIS.M365.5.2.2.3 and CIS.M365.5.2.2.12 as technical evidence for point 6.7.2(f) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 6.7.2(f) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities explicitly
    forbid or deactivate unneeded connections and services. This test requires both checks. CIS.M365.5.2.2.3
    requires one enabled Conditional Access policy that blocks both Exchange ActiveSync and other legacy
    clients, as in MP.NIS2.1016. CIS.M365.5.2.2.12 requires an enabled policy that blocks the device code flow.
    Each policy must target all users and all cloud apps, with no other condition that narrows its scope.
    Neither check evaluates user or group exclusions or the types of guests and external users excluded.
    CIS v7 ignores application exclusions. In CIS v8 an application excluded by ID or by an exclusion filter
    disqualifies a legacy authentication policy. The device code check returns Investigate if it finds
    qualifying policies but all of them exclude applications.
    CISA.MS.AAD.1.1 allows two separate policies for the legacy clients. MT.1052 can accept a compliant
    or domain joined device instead of a block. This test uses the two CIS checks for their stricter criteria.
    The entity decides which connections it needs. These two checks use the CIS benchmark as a guide.
    An entity that needs the device code flow for some devices can fail this test and still meet the point.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1029',
        Title = 'Legacy authentication and the device code flow are blocked (6.7.2(f))',
        Product = 'entra',
        Feature = 'conditional-access',
        Area = 'authentication',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Medium',
        ImplementationCost = 'Medium',
        Mitre = ('T1078.004', 'T1110.003', 'T1528', 'T1566'),
        Control = ('eu-2024-2690:6.7.2(f)'),
        Service = 'Graph',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.5.2.2.3', 'CIS.M365.5.2.2.12' -Reading 'A pass supports point 6.7.2(f) for two ways to sign in to Microsoft Entra ID. Conditional Access policies block legacy authentication and the device code flow for the users and applications they cover.'
}
