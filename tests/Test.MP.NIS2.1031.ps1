function Test-MtNis2ManagedDevicesOnly {
    <#
    .SYNOPSIS
    Runs CIS.M365.5.2.2.9, CIS.M365.5.1.4.1 and CIS.M365.5.2.2.10 as technical evidence for point 6.7.2(g) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    A pass supports point 6.7.2(g). Device join is restricted and the access and registration policies list
    device compliance, optionally with hybrid join, under OR. The CIS v7 verdict does not cover authentication
    strengths, terms of use, custom grants or application exclusions. CIS.M365.5.2.2.9 and CIS.M365.5.2.2.10
    require OR even for a single built-in grant. AND fails with compliantDevice alone. Hybrid join alone also
    fails. An alternative outside builtInControls can permit access. User and group exclusions do not affect the
    verdict. For CIS v8, 5.2.2.9 asks for investigation if every otherwise qualifying policy excludes
    applications by ID or by an exclusion filter. The checks do not test network access.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1031',
        Title = 'Conditional Access policies list device compliance and device join is restricted (6.7.2(g))',
        Product = 'entra',
        Feature = 'conditional-access',
        Area = 'access-control',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'High',
        ImplementationCost = 'High',
        Mitre = ('T1078.004', 'T1098.005'),
        Control = ('eu-2024-2690:6.7.2(g)'),
        Service = 'Graph',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.5.2.2.9', 'CIS.M365.5.1.4.1', 'CIS.M365.5.2.2.10' -Reading 'A pass supports point 6.7.2(g). Device join is restricted and the access and registration policies list device compliance, optionally with hybrid join, under OR. The CIS v7 verdict does not cover authentication strengths, terms of use, custom grants or application exclusions.'
}
