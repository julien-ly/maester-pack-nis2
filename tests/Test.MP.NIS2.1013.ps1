function Test-MtNis2ManagedDeviceForAdmins {
    <#
    .SYNOPSIS
    Runs MT.1014 as technical evidence for point 11.4.1 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.4.1 asks the relevant entities to restrict and control the use of system administration systems in
    accordance with the access control policy. MT.1014 reads the enabled Conditional Access policies and passes
    when one has a device marked as compliant or Microsoft Entra hybrid joined among its grant controls, in all
    cloud apps, for all users or for 14 administrative directory roles, without excluding any of these roles. It
    does not read the users, groups, guest or external user types and applications that a policy excludes, nor
    its conditions, such as platforms or locations, nor an authentication strength, terms of use or custom
    control offered as an alternative to the device. A pass supports the restriction part of 11.4.1 for the
    devices from which these roles sign in to Microsoft Entra cloud apps: devices marked as compliant or hybrid
    joined, not necessarily workstations dedicated to administration.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1013',
        Title = 'A Conditional Access policy for the administrative roles in all cloud apps includes a compliant or Microsoft Entra hybrid joined device among its grant controls (11.4.1)',
        Product = 'entra',
        Feature = 'conditional-access',
        Area = 'privileged-access',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = ('T1078.004', 'T1539', 'T1557'),
        Control = ('eu-2024-2690:11.4.1'),
        Service = 'Graph',
        License = 'AAD_PREMIUM',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'MT.1014' -Reading 'A pass supports the restriction part of point 11.4.1 for the devices from which the administrative roles sign in to Microsoft Entra cloud apps: an enabled Conditional Access policy includes a compliant or Microsoft Entra hybrid joined device among its grant controls. Not evaluated: the users, groups, guest or external user types and applications that the policy excludes, its conditions, an authentication strength offered as an alternative to the device, and whether the devices are dedicated to administration.'
}
