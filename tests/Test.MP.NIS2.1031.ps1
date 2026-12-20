function Test-MtNis2ManagedDevicesOnly {
    <#
    .SYNOPSIS
    Runs CIS.M365.5.2.2.9, CIS.M365.5.1.4.1 and CIS.M365.5.2.2.10 as technical evidence for point 6.7.2(g) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 6.7.2(g) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities where
    appropriate, allow access to their network and information systems only from devices they authorise. This test
    requires all of its checks. `CIS.M365.5.2.2.9` passes when an enabled Conditional Access policy requires a
    compliant device, or optionally a hybrid joined one, for all users in all cloud apps; `CIS.M365.5.2.2.10`, when
    one requires it to register security information. `CIS.M365.5.1.4.1` passes when only selected users or groups,
    or no one, can join devices to Microsoft Entra ID. The policies require a compliant or hybrid joined device for
    access to Microsoft cloud apps and to register security information, and only the users the entity selects can
    join devices. Neither Conditional Access check evaluates user or group exclusions or the types of guests
    and external users excluded. CIS.M365.5.2.2.9 ignores application exclusions in CIS v7. In CIS v8, it
    returns Investigate if it finds qualifying policies but all of them exclude applications by ID or by an
    exclusion filter. The checks do not read access to the entity's own network. The point asks that access
    come only from devices the entity authorises. The checks read Conditional Access policies and the device join
    setting: reading what the policies require in place of the authorisation of devices is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1031',
        Title = 'Access needs a compliant or hybrid joined device, joining devices to Microsoft Entra ID is restricted, and security information is registered from a compliant device (6.7.2(g))',
        Product = 'entra',
        Feature = 'conditional-access',
        Area = 'access-control',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'High',
        ImplementationCost = 'High',
        Mitre = ('T1078.004', 'T1098.005'),
        Control = ('eu-2024-2690:6.7.2(g)'),
        Service = 'Graph',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.5.2.2.9', 'CIS.M365.5.1.4.1', 'CIS.M365.5.2.2.10' -Reading 'A pass supports point 6.7.2(g) for Microsoft cloud apps: the policies require a compliant or hybrid joined device, and only selected users can join devices.'
}
