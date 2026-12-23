function Test-MtNis2KrbtgtPasswordChanged {
    <#
    .SYNOPSIS
    Runs AD-KRBTGT-01 with the entity's interval as technical evidence for point 11.6.2(c) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    A pass supports the rotation interval in point 11.6.2(c) for the domain krbtgt password. Its recorded age is
    within the declared interval. An absent change date also causes failure. AD-KRBTGT-01 compares the recorded
    age to Nis2.KrbtgtRotationDays. The use of local time for the current date and UTC for the last change can
    affect the verdict close to the threshold.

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
    Invoke-MtNis2BuiltInCheck -Id 'AD-KRBTGT-01' -Parameter @{ MaximumPasswordAgeDays = $KrbtgtRotationDays } -Reading "A pass supports the rotation interval in point 11.6.2(c) for the domain krbtgt password. Its recorded age is within the last $interval. An absent change date also causes failure."
}
