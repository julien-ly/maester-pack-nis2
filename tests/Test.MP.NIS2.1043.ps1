function Test-MtNis2DeviceCleanupRule {
    <#
    .SYNOPSIS
    Runs MT.1053 as technical evidence for point 12.4.1 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 12.4.1 of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities develop and
    maintain a complete, accurate, up-to-date and consistent inventory of their assets. MT.1053 passes when a device
    clean-up rule is set in Intune (`deviceInactivityBeforeRetirementInDays` above zero), whatever its number of
    days. The device list of Intune hides devices that no longer check in, which keeps it up to date. Not the
    completeness of the inventory, nor assets that Intune does not manage. The point asks for a complete, accurate
    and up-to-date inventory of assets. The check shows one rule that keeps one inventory up to date: reading it as
    evidence for 12.4.1 is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1043',
        Title = 'An Intune clean-up rule hides devices that stop checking in (12.4.1)',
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

    Invoke-MtNis2BuiltInCheck -Id 'MT.1053' -Scope 'Devices that Microsoft Intune does not manage, and systems outside this Microsoft 365 tenant, are not read.' -Reading 'A pass supports point 12.4.1 for the device inventory of Microsoft Intune: a clean-up rule hides devices that stop checking in.'
}
