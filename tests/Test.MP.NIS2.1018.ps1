function Test-MtNis2PhishingResistantMfaForAdmins {
    <#
    .SYNOPSIS
    Runs CIS.M365.5.2.2.5 as technical evidence for point 11.6.3 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.6.3 asks the relevant entities to use, to the extent feasible, state-of-the-art authentication
    methods, in accordance with the associated assessed risk and the classification of the asset to be accessed,
    and unique authentication information. CIS.M365.5.2.2.5 reads the Conditional Access policies and passes
    when an enabled policy requires, for 15 administrative directory roles in all cloud apps, an authentication
    strength that allows only Windows Hello for Business or platform credential, passkeys (FIDO2) or
    certificate-based multifactor authentication, with no application excluded and no condition that narrows it.
    A policy for all users does not count. It does not read the users, groups and guest or external user types
    that a policy excludes, nor an application filter. A pass supports the state-of-the-art part of 11.6.3 for
    the accounts that hold these roles. Which other accounts need such methods follows from the risk assessment
    of the entity.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1018',
        Title = 'A Conditional Access policy requires phishing-resistant authentication for the administrative roles in all cloud apps (11.6.3)',
        Product = 'entra',
        Feature = 'conditional-access',
        Area = 'privileged-access',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = ('T1078.004', 'T1111'),
        Control = ('eu-2024-2690:11.6.3'),
        Service = 'Graph',
        License = 'AAD_PREMIUM',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.5.2.2.5' -Reading 'A pass supports the state-of-the-art part of point 11.6.3 for the accounts that hold the 15 administrative roles the check lists: an enabled Conditional Access policy requires phishing-resistant authentication for them in all cloud apps. Not evaluated: the users, groups and guest or external user types that the policy excludes, an application filter, and the other accounts.'
}
