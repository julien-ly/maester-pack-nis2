function Test-MtNis2IntuneAuditLogsExported {
    <#
    .SYNOPSIS
    Runs MT.1100 as technical evidence for point 3.2.5 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 3.2.5 of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities maintain and
    back up logs for a predefined period and protect them from unauthorised access or changes. MT.1100 reads the
    diagnostic settings of Microsoft Intune (`microsoft.intune/diagnosticSettings`) and passes when at least one of
    them sends the `AuditLogs` category to a Log Analytics workspace, a storage account or an event hub. The audit
    logs of Microsoft Intune, which record changes to its configuration, leave the service for a destination where
    they can be kept longer and apart from it. The other Intune log categories, the destination, how long it keeps
    the logs and who can change them are not read. Point 3.2.5 asks that logs be kept, backed up and protected. The
    check reads that they are sent elsewhere: reading the export as evidence that they are kept and backed up is
    ours.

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

    Invoke-MtNis2BuiltInCheck -Id 'MT.1100' -Scope 'Logs of services other than Microsoft Intune, and what the destination does with the logs it receives, are not read.' -Reading 'A pass supports point 3.2.5 for the audit logs of Microsoft Intune: a diagnostic setting sends them out of the service.'
}
