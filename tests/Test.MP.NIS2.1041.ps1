function Test-MtNis2DataLossPreventionOn {
    <#
    .SYNOPSIS
    Runs CIS.M365.3.2.1 and CIS.M365.3.2.2 as technical evidence for point 12.2.2(c) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 12.2.2(c) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities provide
    in their asset handling policy that transfers take place in a secure manner, according to the type of asset.
    This test requires all of its checks. `CIS.M365.3.2.1` passes when at least one data loss prevention policy that
    is not a Copilot policy is in enforcement mode; `CIS.M365.3.2.2`, when at least one of them covers Microsoft
    Teams for all accounts, with no exception and no administrative unit scope, and is in enforcement mode. The
    checks read the existence and mode of the policies, not their rules, their recipients nor their effect. Rules
    apply to the sharing of sensitive information in Microsoft 365, Teams included. Not what the policies protect,
    nor transfers outside Microsoft 365. The point asks the asset handling policy to provide that transfers take
    place securely, according to the type of asset. The checks show that rules on the sharing of sensitive
    information are on: reading them as evidence for 12.2.2(c) is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1041',
        Title = 'Data loss prevention policies are on, for Microsoft Teams too (12.2.2(c))',
        Product = 'purview',
        Feature = 'data-loss-prevention',
        Area = 'data-protection',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'Medium',
        ImplementationCost = 'Medium',
        Mitre = ('T1213', 'T1530', 'T1567'),
        Control = ('eu-2024-2690:12.2.2(c)'),
        Service = 'SecurityCompliance',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.3.2.1', 'CIS.M365.3.2.2' -Scope 'Systems and services outside this Microsoft 365 tenant are not read.' -Reading 'A pass supports point 12.2.2(c) for information in Microsoft 365: data loss prevention policies are on, Teams included.'
}
