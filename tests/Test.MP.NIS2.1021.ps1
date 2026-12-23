function Test-MtNis2InactiveComputersDeactivated {
    <#
    .SYNOPSIS
    Runs AD-DCOMP-06 with the entity's inactivity period as technical evidence for point 11.5.4 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.5.4 asks the relevant entities to regularly review the identities for network and information
    systems and their users and, if no longer needed, deactivate them without delay. AD-DCOMP-06 reads the enabled
    computer accounts of the Active Directory domain and their lastLogonTimestamp, and asks for investigation,
    never fails, when one has not logged on for the given number of days or has never logged on. The Regulation
    sets no period: this test passes the entity's own, from the Nis2.ComputerInactiveDays setting, and is skipped
    when it gets no value. The setting starts at 14 days: Microsoft documents that lastLogonTimestamp is updated
    only when its value is 9 to 14 days older than the logon. A pass supports the deactivation part of 11.5.4 for
    the computer accounts of the domain. It does not show the review, nor that a computer still in use is still
    needed. An enabled computer that has never logged on is listed whatever the period.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1021',
        Title = 'No enabled computer account has gone longer without a logon than the entity allows (11.5.4)',
        Product = 'ad',
        Feature = 'computers',
        Area = 'identity-lifecycle',
        ResourceType = 'Computer',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1078.002',
        Control = ('eu-2024-2690:11.5.4'),
        Service = 'ActiveDirectory',
        Permission = ('ActiveDirectory:Ldap:computer:ReadProperty'),
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Days without a logon after which the entity deactivates a computer account.
        [MaesterParameter(Setting = 'Nis2.ComputerInactiveDays')]
        [ValidateRange(14, 365)]
        [int] $ComputerInactiveDays
    )

    if (-not $PSBoundParameters.ContainsKey('ComputerInactiveDays')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.ComputerInactiveDays is not set. Declare the number of days without a logon after which your access control policy deactivates a computer account, from 14 to 365, in the GlobalSettings of maester-config.json: `"GlobalSettings": { "Nis2.ComputerInactiveDays": <days> }`. The Regulation sets no period, so the pack has no default.'
        return $null
    }

    try {
        $inventory = Get-MtADDomainState -Categories @('Computers')
        $computers = @($inventory.Computers | Where-Object { $_ })
    } catch {
        if ($_.Exception -is [UnauthorizedAccessException] -or [string]$_ -match 'access (?:is )?denied|insufficient access rights|accès refusé') {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Check read access to computer accounts in the domain.'
        } else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
        return $null
    }
    if (-not $computers.Count -or @($computers | Where-Object { $null -eq $_.Enabled }).Count) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'No readable computers or missing Enabled state.'
        return $null
    }

    Invoke-MtNis2BuiltInCheck -Id 'AD-DCOMP-06' -Parameter @{ MaximumInactiveDays = $ComputerInactiveDays } -Reading "A pass supports the deactivation part of point 11.5.4 for the computer accounts of the domain: none of them is still enabled after more than $ComputerInactiveDays days without a logon, as lastLogonTimestamp records it."
}
