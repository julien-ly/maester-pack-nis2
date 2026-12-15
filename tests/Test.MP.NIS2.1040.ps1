function Test-MtNis2SensitivityLabelsPublished {
    <#
    .SYNOPSIS
    Runs CIS.M365.3.3.1 as technical evidence for points 12.1.1 and 12.1.2(a) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Points 12.1.1 and 12.1.2(a) of the Annex to Implementing Regulation (EU) 2024/2690 ask that the relevant
    entities lay down classification levels of all assets, information included, for the level of protection
    required (12.1.1) and lay down a system of classification levels for assets (12.1.2(a)). CIS.M365.3.3.1 passes
    when at least one sensitivity label policy is published. Classification levels for information are laid down in
    Microsoft Purview and a label policy publishes them. Information in Microsoft 365 only, not other assets; not
    who receives the labels, whether they match the classification levels of the entity, nor whether content is
    labelled. The point asks for classification levels of all assets. The check reads that a sensitivity label
    policy is published: reading published labels in place of the entity's classification levels is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1040',
        Title = 'A sensitivity label policy is published (12.1.1, 12.1.2(a))',
        Product = 'purview',
        Feature = 'information-protection',
        Area = 'data-protection',
        ResourceType = 'Tenant',
        Severity = 'Low',
        UserImpact = 'Medium',
        ImplementationCost = 'Medium',
        Control = ('eu-2024-2690:12.1.1', 'eu-2024-2690:12.1.2(a)'),
        Service = 'SecurityCompliance',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.3.3.1' -Scope 'Systems and services outside this Microsoft 365 tenant are not read.' -Reading 'A pass supports points 12.1.1 and 12.1.2(a) for information in Microsoft 365: a sensitivity label policy, a system of classification levels, is published.'
}
