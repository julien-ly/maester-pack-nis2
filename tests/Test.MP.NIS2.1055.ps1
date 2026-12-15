function Test-MtNis2DevOpsTokensRestricted {
    <#
    .SYNOPSIS
    Runs AZDO.1031, AZDO.1032, AZDO.1033, AZDO.1035, AZDO.1036 and AZDO.1037 as technical evidence for point 6.2.2(c) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 6.2.2(c) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities lay down
    security requirements regarding development environments. This test requires all of its checks. `AZDO.1031` and
    `AZDO.1037` read the security policies of the Azure DevOps organisation and pass when the expiration of SSH keys
    is validated and the creation of personal access tokens is restricted. `AZDO.1032`, `AZDO.1033`, `AZDO.1035` and
    `AZDO.1036` read the Azure DevOps policies of the Microsoft Entra tenant and pass when global and full-scope
    tokens are restricted, their lifespan is limited and leaked tokens are revoked automatically. Security
    requirements on the credentials of the development environment are applied: personal access tokens are
    restricted, limited in time and in scope, revoked when leaked, and SSH keys expire. `AZDO.1035` reports the
    maximum lifespan that is set and `AZDO.1037` the users and groups exempted, without judging them; the tokens
    already issued are not read. Point 6.2.2(c) asks the entity to lay down security requirements for its
    development environments. The checks read settings that apply requirements of this kind: reading them in place
    of the entity's own requirements is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1055',
        Title = 'Azure DevOps restricts personal access tokens and SSH keys (6.2.2(c))',
        Product = 'azure-devops',
        Feature = 'security-policies',
        Area = 'authentication',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Medium',
        ImplementationCost = 'Low',
        Mitre = ('T1552.004', 'T1528', 'T1550.001', 'T1552.001', 'T1593.003'),
        Control = ('eu-2024-2690:6.2.2(c)'),
        Service = 'AzureDevOps',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'AZDO.1031', 'AZDO.1032', 'AZDO.1033', 'AZDO.1035', 'AZDO.1036', 'AZDO.1037' -Scope 'Azure DevOps organisations other than the one Maester connects to, and development platforms outside Microsoft, are not read.' -Reading 'A pass supports point 6.2.2(c) for the credentials of Azure DevOps: personal access tokens are restricted and SSH keys expire.'
}
