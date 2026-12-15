function Test-MtNis2UnifiedAuditLogOn {
    <#
    .SYNOPSIS
    Runs CIS.M365.3.1.1 as technical evidence for points 3.2.1 and 3.2.3(e) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Points 3.2.1 and 3.2.3(e) of the Annex to Implementing Regulation (EU) 2024/2690 ask that the relevant entities
    lay down procedures and use tools to monitor and log activities on their network and information systems, to
    detect events that could be considered as incidents (3.2.1) and include in their logs, where appropriate, all
    privileged access to systems and applications and the activities of administrative accounts (3.2.3(e)).
    CIS.M365.3.1.1 reads whether Microsoft 365 audit log search is on (`UnifiedAuditLogIngestionEnabled`), through
    Exchange Online, as for `MP.NIS2.1011`. Microsoft Purview records user and admin activity across the Microsoft
    365 services in the unified audit log: a tool that logs activities, for 3.2.1, and the activities of
    administrators, for 3.2.3(e). Not the procedures, the monitoring or the detection that 3.2.1 also asks for, nor
    who reviews the log, nor privileged access outside Microsoft 365. Points 3.2.1 and 3.2.3(e) ask for activities
    to be monitored and logged, privileged access and administrative activity included. The check reads that the
    unified audit log is on: reading that setting as the logging the points ask for is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1022',
        Title = 'The unified audit log records user and admin activity across Microsoft 365 (3.2.1, 3.2.3(e))',
        Product = 'purview',
        Feature = 'audit',
        Area = 'logging-and-detection',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1685.002',
        Control = ('eu-2024-2690:3.2.1', 'eu-2024-2690:3.2.3(e)'),
        Service = 'ExchangeOnline',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.3.1.1' -Scope 'Systems and services outside this Microsoft 365 tenant are not read.' -Reading 'A pass supports point 3.2.1 for one logging tool, the unified audit log of Microsoft 365, and point 3.2.3(e) for the activities of administrators in Microsoft 365: the log is on.'
}
