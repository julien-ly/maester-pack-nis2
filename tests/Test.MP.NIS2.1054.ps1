function Test-MtNis2DevOpsPipelinesRestricted {
    <#
    .SYNOPSIS
    Runs AZDO.1015, AZDO.1016, AZDO.1017, AZDO.1018, AZDO.1022, AZDO.1023 and AZDO.1025 as technical evidence for point 6.2.2(c) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 6.2.2(c) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities lay down
    security requirements regarding development environments. This test requires all of its checks. The checks read
    the pipeline settings of the Azure DevOps organisation. `AZDO.1015` passes when only variables marked settable
    at queue time can be set; `AZDO.1016` and `AZDO.1017` when the job authorization scope of non-release and of
    classic release pipelines is limited to the current project; `AZDO.1018` when YAML pipelines reach only the
    repositories they reference; `AZDO.1022` when forkProtectionEnabled is true; `AZDO.1023` when Marketplace tasks are disabled; and `AZDO.1025` when the arguments of shell
    tasks are validated. Security requirements on one part of the development environment, the pipelines of the
    organisation, are applied: a run reaches only its project and the repositories it names, takes no arbitrary
    variables, runs no Marketplace task and validates shell arguments. Project-level settings, agents, service
    connections and other development tools are not read. Point 6.2.2(c) asks the entity to lay down security
    requirements for its development environments. The checks read settings that apply requirements of this kind:
    reading them in place of the entity's own requirements is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1054',
        Title = 'Azure DevOps limits what pipelines can reach and run (6.2.2(c))',
        Product = 'azure-devops',
        Feature = 'pipelines',
        Area = 'engineering-systems',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = ('T1677', 'T1550.001', 'T1213.003', 'T1195.001', 'T1059'),
        Control = ('eu-2024-2690:6.2.2(c)'),
        Service = 'AzureDevOps',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'AZDO.1015', 'AZDO.1016', 'AZDO.1017', 'AZDO.1018', 'AZDO.1022', 'AZDO.1023', 'AZDO.1025' -Scope 'Azure DevOps organisations other than the one Maester connects to, and development platforms outside Microsoft, are not read.' -Reading 'A pass supports point 6.2.2(c) for the pipelines of the Azure DevOps organisation: the organisation sets restrictions on project access and inputs. AZDO.1022 uses forkProtectionEnabled. The displayed settings for secrets, job scope and the comment requirement do not determine its verdict.'
}
