function Test-MtNis2BitLockerKeyReadRestricted {
    <#
    .SYNOPSIS
    Runs CIS.M365.5.1.4.6 as technical evidence for point 9.2(c) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 9.2(c) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities establish in
    their cryptography policy their approach to key management, including how keys are stored and how authorised
    users obtain access to them. CIS.M365.5.1.4.6 passes when the authorization policy of Microsoft Entra ID does
    not let owners who are not administrators recover the BitLocker keys of their own devices in self-service
    (`allowedToReadBitlockerKeysForOwnedDevice`). Access to the BitLocker keys stored in Microsoft Entra ID is
    limited: owners cannot recover them in self-service, and administrators with a role that allows it still can.
    One method of 9.2(c)(iv), for one kind of key; not the other methods of 9.2(c). Point 9.2(c) says what the
    policy establishes on key management. The check shows one method in force, for one kind of key: reading it as
    evidence for 9.2(c) is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1038',
        Title = 'Owners cannot recover the BitLocker keys of their own devices in self-service (9.2(c))',
        Product = 'entra',
        Feature = 'devices',
        Area = 'access-control',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1552',
        Control = ('eu-2024-2690:9.2(c)'),
        Service = 'Graph',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.5.1.4.6' -Reading 'A pass supports point 9.2(c)(iv) for the BitLocker recovery keys stored in Microsoft Entra ID: owners who are not administrators cannot recover them in self-service.'
}
