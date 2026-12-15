function Test-MtNis2NoUnconstrainedDelegation {
    <#
    .SYNOPSIS
    Runs AD-DCOMP-02 and AD-USER-29 as technical evidence for point 11.3.2(c) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.3.2(c) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities
    individualise and restrict system administration privileges to the highest extent possible. This test requires
    all of its checks. The test first reads the computer accounts, the domain controllers and the user accounts of
    the domain. When one of them could not be read, it is skipped with the category named, since both checks would
    then pass on nothing, unless an account that was read already has `TrustedForDelegation` set: a user account,
    or, with the domain controllers read, a computer that is not one of them; the checks then run, and fail.
    `AD-DCOMP-02` reads the computer accounts and the domain controllers, and passes when no computer other than a
    domain controller has `TrustedForDelegation` set; `AD-USER-29` reads the user accounts and passes when none has
    `TrustedForDelegation` set, and lists those with `TrustedToAuthForDelegation` (protocol transition) without
    failing them. Constrained delegation alone is not read. Outside the domain controllers, no account can receive
    and reuse the Kerberos tickets of the users who connect to it, administrators included, which would let whoever
    controls it act with their privileges anywhere in the domain. Constrained and resource-based delegation, and
    other administration privileges, are not read. Point 11.3.2(c) asks that administration privileges be
    restricted. Unconstrained delegation lets an account act with the privileges of any user who connects to it:
    reading its absence as one of those restrictions is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1076',
        Title = 'No account outside the domain controllers is trusted for unconstrained delegation (11.3.2(c))',
        Product = 'ad',
        Feature = 'computers',
        Area = 'authentication',
        ResourceType = 'Computer',
        Severity = 'High',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = ('T1558', 'T1550.003'),
        Control = ('eu-2024-2690:11.3.2(c)'),
        Service = 'ActiveDirectory',
        Permission = ('ActiveDirectory:Ldap:computer:ReadProperty', 'ActiveDirectory:Ldap:nTDSDSA:ReadProperty', 'ActiveDirectory:Ldap:user:ReadProperty'),
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    # AD-DCOMP-02 and AD-USER-29 pass on an empty collection, and a category that could not be read is null. The test is skipped,
    # with the category named, unless a collection that was read already shows a delegation that fails a check.
    $adState = Get-MtADDomainState -Categories @('Computers', 'DomainControllers', 'Users')
    if ($null -ne $adState) {
        $computers = @($adState.Computers | Where-Object { $_ }); $dcs = @($adState.DomainControllers | Where-Object { $_ }); $users = @($adState.Users | Where-Object { $_ })
        $unread = @(@{ 'computer accounts' = $computers.Count; 'domain controllers' = $dcs.Count; 'user accounts' = $users.Count }.GetEnumerator() | Where-Object { $_.Value -eq 0 } | ForEach-Object { $_.Key } | Sort-Object)
        if ($unread.Count -gt 0) {
            $dcNames = @($dcs | ForEach-Object { $_.Name })
            $shown = @($users | Where-Object { $_.TrustedForDelegation -eq $true }).Count
            if ($dcs.Count -gt 0) { $shown += @($computers | Where-Object { $dcNames -notcontains $_.Name -and $_.TrustedForDelegation -eq $true }).Count }
            if ($shown -eq 0) {
                Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "The $($unread -join ' and the ') of the domain could not be read, and the checks would pass on nothing."
                return $null
            }
        }
    }

    Invoke-MtNis2BuiltInCheck -Id 'AD-DCOMP-02', 'AD-USER-29' -Scope 'Domain controllers of other domains, and systems outside the Active Directory domain, are not read.' -Reading 'A pass supports the restriction part of point 11.3.2(c) for Kerberos delegation: outside the domain controllers, no account is trusted for unconstrained delegation.'
}
