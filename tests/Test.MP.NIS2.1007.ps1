function Test-MtNis2AppRegistrationRestricted {
    <#
    .SYNOPSIS
    Runs CIS.M365.5.1.2.2 as technical evidence for point 11.2.2(a) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.2.2(a) asks the relevant entities to assign and revoke access rights based on the principles of
    need-to-know, least privilege and separation of duties. CIS.M365.5.1.2.2 reads the default user permissions
    of Microsoft Entra ID and passes when users cannot register applications: only users with a role that allows
    it, such as Application Developer, can. A pass supports the least privilege part of 11.2.2(a) for one right
    that Microsoft Entra ID gives member users by default. It does not show need-to-know or separation of
    duties, nor how access rights are assigned and revoked, and it does not read the separate setting for agent
    identity blueprints.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1007',
        Title = 'Only users with a role that allows it can register applications (11.2.2(a))',
        Product = 'entra',
        Feature = 'user-settings',
        Area = 'applications',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = ('T1098.001', 'T1528'),
        Control = ('eu-2024-2690:11.2.2(a)'),
        Service = 'Graph',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.5.1.2.2' -Reading 'A pass supports the least privilege part of point 11.2.2(a) for one right that Microsoft Entra ID gives member users by default: users cannot register applications unless a role allows it. The separate setting for agent identity blueprints is not read.'
}
