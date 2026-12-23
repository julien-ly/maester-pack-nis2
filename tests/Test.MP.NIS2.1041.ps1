function Test-MtNis2DataLossPreventionOn {
    <#
    .SYNOPSIS
    Runs CIS.M365.3.2.1 and CIS.M365.3.2.2 as technical evidence for point 12.2.2(c) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 12.2.2(c) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities provide
    in their asset handling policy that transfers take place in a secure manner, according to the type of asset.
    Both checks require an enabled data loss prevention policy. CIS.M365.3.2.2 requires Teams coverage for
    all accounts without administrative unit scope. Maester 3.0.0 excludes Copilot policies, ignores rules
    and rejects Teams policies with exceptions. In Maester 3.1.0-rc04, CIS.M365.3.2.1 requires an Exchange,
    SharePoint, OneDrive or Teams location. CIS.M365.3.2.2 requires an enabled rule. It returns Investigate
    if every otherwise qualifying Teams policy has exceptions and at least one such policy exists.
    Neither version verifies whether a transfer is blocked.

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

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.3.2.1', 'CIS.M365.3.2.2' -Scope 'Systems and services outside this Microsoft 365 tenant are not read.' -Reading 'A pass supports point 12.2.2(c) for information in Microsoft 365. The checks assess policy mode and Teams coverage. Maester 3.0.0 does not read rules. Maester 3.1.0-rc04 requires an enabled Teams policy with an enabled rule. Neither version verifies whether a transfer is blocked.'
}
