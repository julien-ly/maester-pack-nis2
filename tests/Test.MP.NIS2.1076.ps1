function Test-MtNis2NoUnconstrainedDelegation {
    <#
    .SYNOPSIS
    Checks computer and user accounts for unconstrained delegation as evidence for point 11.3.2(c) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.3.2(c) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities
    individualise and restrict system administration privileges to the highest extent possible. The test uses
    AD-DCOMP-02 when available. Otherwise the pack checks the cached
    computer inventory, excludes managed service accounts and identifies domain controllers by serverReference
    or, when absent, DNS name. AD-USER-29 checks user accounts. Either check fails the test if it finds
    TrustedForDelegation outside the domain controllers, even if another inventory is unavailable. Protocol
    transition alone does not fail the test. Unconstrained delegation lets a service reuse the Kerberos tickets
    of the users who connect to it, administrators included. This check covers user and computer accounts
    in the domain. The absence of unconstrained delegation is evidence of a restriction on administrative
    privileges. The interpretation is ours.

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

    $reading = 'A pass supports the restriction part of point 11.3.2(c) by showing that none of the user or computer accounts checked outside the domain controllers is trusted for unconstrained delegation. The separate managed service account inventory is not evaluated.'
    $adState = Get-MtADDomainState -Categories @('Computers', 'DomainControllers', 'Users')
    $computers = @($adState.Computers | Where-Object { $_ })
    $dcs = @($adState.DomainControllers | Where-Object { $_ })
    $users = @($adState.Users | Where-Object { $_ })
    $has02 = @(Get-MtTest -Id 'AD-DCOMP-02' -ErrorAction SilentlyContinue | Where-Object { $_.Id -eq 'AD-DCOMP-02' }).Count -gt 0
    if (-not $has02) {
        $managed = 'msDS-ManagedServiceAccount', 'msDS-GroupManagedServiceAccount', 'msDS-DelegatedManagedServiceAccount'
        $computers = @($computers | Where-Object { -not @($_.ObjectClass | Where-Object { $_ -in $managed }).Count })
    }
    $unread = @(@{ 'computer accounts' = $computers.Count; 'domain controllers' = $dcs.Count; 'user accounts' = $users.Count }.GetEnumerator() | Where-Object { $_.Value -eq 0 } | ForEach-Object { $_.Key } | Sort-Object)

    if ($has02) {
        if ($unread.Count -gt 0) {
            $dcNames = @($dcs | ForEach-Object { $_.Name })
            $shown = @($users | Where-Object { $_.TrustedForDelegation -eq $true }).Count
            if ($dcs.Count -gt 0) { $shown += @($computers | Where-Object { $dcNames -notcontains $_.Name -and $_.TrustedForDelegation -eq $true }).Count }
            if ($shown -eq 0) {
                Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "No data for $($unread -join ' and ')."
                return $null
            }
        }
        Invoke-MtNis2BuiltInCheck -Id 'AD-DCOMP-02', 'AD-USER-29' -Reading $reading
        return
    }

    # A DNS name identifies a controller only when its serverReference is absent.
    $references = @($dcs | Where-Object { $_.ServerReference } | ForEach-Object { $_.ServerReference })
    $dns = @($dcs | Where-Object { -not $_.ServerReference } | ForEach-Object { ([string]$_.DnsHostName).TrimEnd('.') })
    $unknownDc = $dns -contains ''
    $invalid = $unknownDc
    $trusted = 0
    foreach ($computer in $computers) {
        if (-not $dcs.Count -or $unknownDc) { break }
        if ($computer.ObjectClass -notcontains 'computer' -or [string]::IsNullOrWhiteSpace($computer.DistinguishedName)) { $invalid = $true; continue }
        if ($references -contains $computer.DistinguishedName) { continue }
        if ($dns.Count -and -not $computer.DnsHostName -and $computer.TrustedForDelegation) { $invalid = $true; continue }
        if ($dns -contains ([string]$computer.DnsHostName).TrimEnd('.')) { continue }
        if ($computer.TrustedForDelegation -isnot [bool]) { $invalid = $true; continue }
        if ($computer.TrustedForDelegation) { $trusted++ }
    }
    $result = if ($trusted) { 'Failed' } elseif ($invalid) { 'Error' } elseif ($unread.Count) { 'Skipped' } else { 'Passed' }
    $detail = "The pack found $(Format-MtNis2Count -Count $trusted -Singular 'computer account' -Plural 'computer accounts') trusted for unconstrained delegation outside the domain controllers."
    if ($invalid) { $detail += ' An account class, computer identity or delegation flag could not be verified.' }
    if ($unread.Count) { $detail += " No data for $($unread -join ' and ')." }
    $machine = [pscustomobject]@{ Id = 'Pack inventory and non-DC computers'; Result = $result; Body = $detail }
    Invoke-MtNis2BuiltInCheck -Id 'AD-USER-29' -LocalCheck $machine -Reading $reading
}
