function Test-MtNis2GitHubOrganisationRestricted {
    <#
    .SYNOPSIS
    Runs CIS.GH.1.2.2, CIS.GH.1.3.2 and CIS.GH.1.3.8 as technical evidence for point 6.2.2(c) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 6.2.2(c) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities lay down
    security requirements regarding development environments. This test requires all of its checks. The checks read
    the settings of the GitHub organisation. `CIS.GH.1.2.2` passes when members cannot create public or private
    repositories, `CIS.GH.1.3.2` when members cannot create teams, and `CIS.GH.1.3.8` when the base permission of
    members on repositories is strict. Security requirements on who shapes the development environment are applied
    in the GitHub organisation: public and private repository creation and team creation are restricted, and members
    start with strict permissions. Repository rules, Actions settings and other organisations are not read.
    `CIS.GH.1.2.3` and `CIS.GH.1.2.4` are left out: when members can delete repositories or issues, they ask for a
    manual review instead of failing. Point 6.2.2(c) asks the entity to lay down security requirements for its
    development environments. The checks read settings that apply requirements of this kind: reading them in place
    of the entity's own requirements is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1057',
        Title = 'The GitHub organisation limits who creates repositories and teams, and sets strict base permissions (6.2.2(c))',
        Product = 'github',
        Feature = 'organization-settings',
        Area = 'access-control',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Medium',
        ImplementationCost = 'Low',
        Mitre = ('T1567.001', 'T1677', 'T1195.002'),
        Control = ('eu-2024-2690:6.2.2(c)'),
        Service = 'GitHub',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.GH.1.2.2', 'CIS.GH.1.3.2', 'CIS.GH.1.3.8' -Scope 'GitHub organisations other than the one Maester connects to, and other development platforms, are not read.' -Reading 'A pass supports point 6.2.2(c) for the GitHub organisation: members cannot create public or private repositories or teams, and their base repository permission is none or read. Internal repositories are outside the verdict.'
}
