function Test-MtNis2IntuneAuditLogsExported {
    <#
    .SYNOPSIS
    Runs MT.1100 as technical evidence for point 3.2.5 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    A pass supports point 3.2.5. At least one Intune diagnostic setting that this connection can read enables
    AuditLogs. The destination type does not affect the verdict. MT.1100 labels Log Analytics, storage accounts
    and event hubs. Another destination may appear as Unknown. A category group alone does not count as an
    explicit AuditLogs entry. Actual receipt is outside this check.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1050',
        Title = 'A diagnostic setting exports the audit logs of Microsoft Intune (3.2.5)',
        Product = 'intune',
        Feature = 'tenant-administration',
        Area = 'logging-and-detection',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1685.002',
        Control = ('eu-2024-2690:3.2.5'),
        Service = 'Azure',
        License = 'INTUNE_A',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'MT.1100' -Scope 'Logs of services other than Microsoft Intune, and what the destination does with the logs it receives, are not read.' -Reading 'A pass supports point 3.2.5. At least one Intune diagnostic setting that this connection can read enables AuditLogs. The destination type does not affect the verdict.'
}
