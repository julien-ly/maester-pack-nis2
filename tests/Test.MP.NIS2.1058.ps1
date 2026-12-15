function Test-MtNis2DevOpsAuditStreamed {
    <#
    .SYNOPSIS
    Runs AZDO.1002 and AZDO.1010 as technical evidence for points 3.2.3(f) and 3.2.5 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Points 3.2.3(f) and 3.2.5 of the Annex to Implementing Regulation (EU) 2024/2690 ask that the relevant entities
    include in their logs, where appropriate, access or changes to critical configuration and backup files
    (3.2.3(f)) and maintain and back up logs for a predefined period and protect them from unauthorised access or
    changes (3.2.5). This test requires all of its checks. `AZDO.1002` reads the security policies of the Azure
    DevOps organisation and passes when audit events are logged. `AZDO.1010` passes when at least one audit stream
    sends them out of the organisation; it is skipped with a service principal. In Maester 3.0.0, `AZDO.1010` is
    skipped, not failed, when the organisation has no audit stream, so the part of 3.2.5 can give no fail. Should
    `AZDO.1010` leave Maester (pull request [#2491](https://github.com/maester365/maester/pull/2491)), the test is
    skipped and its reason names the installed version. Changes to the configuration of the Azure DevOps
    organisation, its policies, permissions and pipelines, are logged, and the log leaves the organisation for a
    destination where it can be kept longer. The destination, how long it keeps the events and backup files are not
    read. With no audit stream, `AZDO.1010` is skipped rather than failed in Maester 3.0.0. Point 3.2.5 asks that
    logs be kept, backed up and protected. The checks read that the audit log exists and is sent elsewhere: reading
    the stream as evidence that it is kept and backed up is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1058',
        Title = 'Azure DevOps logs audit events and streams them out of the organisation (3.2.3(f), 3.2.5)',
        Product = 'azure-devops',
        Feature = 'auditing',
        Area = 'logging-and-detection',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = ('T1685.002', 'T1070'),
        Control = ('eu-2024-2690:3.2.3(f)', 'eu-2024-2690:3.2.5'),
        Service = 'AzureDevOps',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'AZDO.1002', 'AZDO.1010' -Scope 'Azure DevOps organisations other than the one Maester connects to, and development platforms outside Microsoft, are not read.' -Reading 'A pass supports points 3.2.3(f) and 3.2.5 for the Azure DevOps organisation: its audit events are logged and streamed out of it.'
}
