function Test-MtNis2GpoNoStoredPassword {
    <#
    .SYNOPSIS
    Runs AD-GPOREP-17 and AD-GPOREP-19 as technical evidence for point 11.6.2(b) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.6.2(b) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities control
    the allocation to users and management of secret authentication information by a process that ensures the
    confidentiality of the information. This test requires all of its checks. The test first reads the Group Policy
    objects of the domain and their SYSVOL files. With no Group Policy object read, or with one whose SYSVOL files
    could not be read, it is skipped, since both checks count such an object as clean, unless a file that was read
    holds a secret: the checks then run, and fail. Otherwise `AD-GPOREP-17` passes when no Group Policy Preferences
    file holds a `cpassword` attribute, whose key Microsoft published, and `AD-GPOREP-19` when no file holds, in
    clear text, one of ten common default passwords that the check lists. No password set through Group Policy
    Preferences, and none of the common default passwords that the check lists, can be read by any user of the
    domain from SYSVOL. Other passwords in clear text in SYSVOL, scripts, files that cannot be parsed and secrets
    outside SYSVOL are not read. Point 11.6.2(b) asks for a process that keeps secret authentication information
    confidential. The checks read one place where that confidentiality is known to fail: reading their absence as
    part of that process is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1074',
        Title = 'No Group Policy object holds a cpassword or a common default password in SYSVOL (11.6.2(b))',
        Product = 'ad',
        Feature = 'group-policy',
        Area = 'authentication',
        ResourceType = 'GroupPolicy',
        Severity = 'Critical',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = ('T1552.006', 'T1552.001'),
        Control = ('eu-2024-2690:11.6.2(b)'),
        Service = 'ActiveDirectory',
        Permission = ('ActiveDirectory:Ldap:groupPolicyContainer.gPCFileSysPath:ReadProperty', 'ActiveDirectory:File:SYSVOL:Read'),
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    # AD-GPOREP-17 and AD-GPOREP-19 count a Group Policy object whose SYSVOL files could not be read as clean: the test is skipped instead.
    $gpoState = Get-MtADGpoState
    if ($null -ne $gpoState) {
        $reports = @($gpoState.GPOReports | Where-Object { $null -ne $_ })
        if ($reports.Count -eq 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'No Group Policy object of the domain could be read, so both checks would pass on nothing.'
            return $null
        }
        $unread = @($reports | Where-Object { $null -eq $_.CpasswordFound }).Count
        # A secret found in a file that was read fails the checks whatever the unread objects hold: they run.
        $found = @($reports | Where-Object { $_.CpasswordFound -eq $true -or $_.DefaultPasswordFound -eq $true }).Count
        if ($unread -gt 0 -and $found -eq 0) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "The SYSVOL files of $unread of the $($reports.Count) Group Policy objects could not be read, and both checks would count them as clean."
            return $null
        }
    }

    Invoke-MtNis2BuiltInCheck -Id 'AD-GPOREP-17', 'AD-GPOREP-19' -Scope 'Domain controllers of other domains, and systems outside the Active Directory domain, are not read.' -Reading 'A pass supports the confidentiality part of point 11.6.2(b) for the passwords that Group Policy sets: none can be read from SYSVOL.'
}
