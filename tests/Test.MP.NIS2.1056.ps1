function Test-MtNis2DevOpsCodeScanning {
    <#
    .SYNOPSIS
    Runs AZDO.1039, AZDO.1040, AZDO.1041, AZDO.1042, AZDO.1043 and AZDO.1044 as technical evidence for point 6.2.2(d) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 6.2.2(d) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities establish
    and implement security testing processes in the development life cycle. This test requires all of its checks.
    The checks read the Advanced Security settings of the Azure DevOps organisation. `AZDO.1039` and `AZDO.1042`
    pass when new repositories are enrolled in Secret Protection and Code Security automatically, `AZDO.1040` and
    `AZDO.1043` when every existing Git repository is enrolled in them, `AZDO.1041` when push protection blocks
    secrets, and `AZDO.1044` when dependency scanning and CodeQL alerts are on. They are skipped when the
    organisation uses the bundled Advanced Security plan, or when there is no repository to read. Security testing
    runs in the development life cycle of the organisation: secrets, vulnerable dependencies and code flaws are
    looked for in every repository, and secret pushes are blocked. Whether alerts are handled, other testing such as
    penetration tests, and repositories outside Azure Repos are not read. Point 6.2.2(d) asks for security testing
    processes. The checks read that scanning tools are on: reading them as those processes is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1056',
        Title = 'Azure DevOps enrols every Git repository in secret, dependency and code scanning (6.2.2(d))',
        Product = 'azure-devops',
        Feature = 'repositories',
        Area = 'engineering-systems',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = ('T1552.001', 'T1195.001', 'T1190'),
        Control = ('eu-2024-2690:6.2.2(d)'),
        Service = 'AzureDevOps',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'AZDO.1039', 'AZDO.1040', 'AZDO.1041', 'AZDO.1042', 'AZDO.1043', 'AZDO.1044' -Scope 'Azure DevOps organisations other than the one Maester connects to, and development platforms outside Microsoft, are not read.' -Reading 'A pass supports point 6.2.2(d) for the Git repositories of the Azure DevOps organisation: they are scanned for secrets, vulnerable dependencies and code flaws.'
}
