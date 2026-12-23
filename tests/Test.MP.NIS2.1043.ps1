function Test-MtNis2DeviceCleanupRule {
    <#
    .SYNOPSIS
    Runs MT.1053 as technical evidence for point 12.4.1 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    A pass supports point 12.4.1. At least one Intune cleanup rule that this connection can read sets an
    inactivity period. A rule for a single platform can suffice. MT.1053 does not check that every platform has
    a rule or that cleanup covers the entire inventory.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1043',
        Title = 'An Intune device cleanup rule sets an inactivity period (12.4.1)',
        Product = 'intune',
        Feature = 'tenant-administration',
        Area = 'devices',
        ResourceType = 'Tenant',
        Severity = 'Low',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Control = ('eu-2024-2690:12.4.1'),
        Service = 'Graph',
        License = 'INTUNE_A',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'MT.1053' -Scope 'Devices that Microsoft Intune does not manage, and systems outside this Microsoft 365 tenant, are not read.' -Reading 'A pass supports point 12.4.1. At least one Intune cleanup rule that this connection can read sets an inactivity period. A rule for a single platform can suffice.'
}
