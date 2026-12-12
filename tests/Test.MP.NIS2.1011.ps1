function Test-MtNis2AuditLogEnabled {
    <#
    .SYNOPSIS
    Runs CIS.M365.3.1.1 as technical evidence for points 11.2.2(f) and 11.5.2(d) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Points 11.2.2(f) and 11.5.2(d) ask the relevant entities to apply logging to the management of access rights
    and to the management of identities. CIS.M365.3.1.1 reads the audit setting of the organisation in Exchange
    Online and passes when audit log search is on, so that the Microsoft 365 unified audit log records user and
    admin activity. Microsoft documents that this log holds the user, group, application, domain and directory
    activities of Microsoft Entra ID performed in the Microsoft 365 admin center or the Azure management portal.
    A pass supports both points for identities and access rights managed in Microsoft Entra ID and Microsoft
    365. Microsoft Entra ID also keeps its own audit log, which this setting does not turn on or off, so a pass
    shows the records kept in Microsoft Purview rather than logging that would be missing otherwise.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1011',
        Title = 'The Microsoft 365 unified audit log is turned on (11.2.2(f), 11.5.2(d))',
        Product = 'purview',
        Feature = 'audit',
        Area = 'logging-and-detection',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1685.002',
        Control = ('eu-2024-2690:11.2.2(f)', 'eu-2024-2690:11.5.2(d)'),
        Service = 'ExchangeOnline',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.3.1.1' -Reading 'A pass supports points 11.2.2(f) and 11.5.2(d) for Microsoft Entra ID and Microsoft 365: audit log search is on, so the unified audit log records user and admin activity, including changes to users, groups, roles and applications. Events, retention, exports and the review of the log are not read.'
}
