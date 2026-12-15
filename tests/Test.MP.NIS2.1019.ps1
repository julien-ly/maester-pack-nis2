function Test-MtNis2KrbtgtPasswordChanged {
    <#
    .SYNOPSIS
    Runs AD-KRBTGT-01 with the entity's interval as technical evidence for point 11.6.2(c) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.6.2(c) asks the relevant entities to require the change of authentication credentials initially, at
    predefined intervals and upon suspicion that the credentials were compromised. AD-KRBTGT-01 reads when the
    password of the krbtgt account of the Active Directory domain was last set, and fails when that is longer ago
    than the given number of days. The Regulation sets no interval: this test passes the entity's own, from the
    Nis2.KrbtgtRotationDays setting, and is skipped when it gets no value. A pass supports the predefined
    intervals part of 11.6.2(c) for one credential of the domain, the password from which its Key Distribution
    Center derives the key of Kerberos tickets; reading that password as an authentication credential of the point
    is an interpretation. It does not show a change upon suspicion of compromise, nor the credentials of users.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1019',
        Title = 'The password of the krbtgt account was changed within the interval the entity sets (11.6.2(c))',
        Product = 'ad',
        Feature = 'account-security',
        Area = 'authentication',
        ResourceType = 'User',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = 'T1558.001',
        Control = ('eu-2024-2690:11.6.2(c)'),
        Service = 'ActiveDirectory',
        Permission = ('ActiveDirectory:Ldap:user:ReadProperty'),
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Days after which the entity changes the password of the krbtgt account.
        [MaesterParameter(Setting = 'Nis2.KrbtgtRotationDays')]
        [ValidateRange(1, 3650)]
        [int] $KrbtgtRotationDays
    )

    if (-not $PSBoundParameters.ContainsKey('KrbtgtRotationDays')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.KrbtgtRotationDays is not set. Declare the number of days after which your access control policy changes the password of the krbtgt account, from 1 to 3650, in the GlobalSettings of maester-config.json: `"GlobalSettings": { "Nis2.KrbtgtRotationDays": <days> }`. The Regulation sets no interval, so the pack has no default.'
        return $null
    }

    $interval = if ($KrbtgtRotationDays -eq 1) { 'day' } else { "$KrbtgtRotationDays days" }
    Invoke-MtNis2BuiltInCheck -Id 'AD-KRBTGT-01' -Parameter @{ MaximumPasswordAgeDays = $KrbtgtRotationDays } -Reading "A pass supports the predefined intervals part of point 11.6.2(c) for one credential of the domain, the password of the krbtgt account: it was changed within the last $interval."
}
