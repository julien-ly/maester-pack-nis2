function Test-MtNis2GpoNoStoredPassword {
    <#
    .SYNOPSIS
    Checks SYSVOL for exposed passwords as evidence for point 11.6.2(b) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.6.2(b) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities control
    the allocation to users and management of secret authentication information by a process that ensures the
    confidentiality of the information. AD-GPOREP-17 checks XML for nonempty cpassword attributes. AD-GPOREP-19
    checks XML and security templates for listed default passwords. With separate checks and no finding, the pack requests investigation.
    It runs AD-GPOREP-17 alone only when
    Maester records the merger. An incomplete scan with no finding cannot support a pass. Scripts, other clear
    text passwords and secrets outside SYSVOL are outside the scope of the checks. We treat the absence of these
    findings as technical evidence that the entity protects credentials in Group Policy.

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

    try {
        $state = Get-MtADGpoState -ErrorAction Stop
    } catch {
        $code = Get-MtNis2HttpStatus -ErrorRecord $_
        if ($code -in 401, 403 -or (-not $code -and ($_.Exception -is [UnauthorizedAccessException] -or
                $_.Exception.Message -match 'Access (is )?denied|insufficient access rights|accès refusé|Unauthorized|Forbidden|\b(401|403)\b'))) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Check the directory permissions in the pack README.'
            return $null
        }
        throw
    }
    $reports = @($state.GPOReports | Where-Object { $null -ne $_ })
    $found = @($reports | Where-Object { $_.CpasswordFound -eq $true -or $_.DefaultPasswordFound -eq $true }).Count
    $unread = @($reports | Where-Object {
        $null -eq $_.CpasswordFound -or $null -eq $_.DefaultPasswordFound -or
        ($_.PSObject.Properties['Errors'] -and @($_.Errors | Where-Object { $_ }).Count)
    }).Count
    if (-not $found -and (-not $reports.Count -or $unread)) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'The domain returned no GPO reports or the SYSVOL scan was incomplete. No secret was reported in the data read.'
        return $null
    }

    $reported = @($reports | ForEach-Object { ([string]$_.GPOId).Trim('{}') })
    $missing = @($state.GPOLinks | Where-Object { $_ -and ([string]$_.GpoGuid).Trim('{}') -notin $reported })
    if (-not $found -and ($missing.Count -or -not $reported.Count)) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'A linked GPO has no readable report.'
        return $null
    }

    # The absence of 19 alone does not establish that 17 now covers both checks.
    $has17 = @(Get-MtTest -Id 'AD-GPOREP-17' -ErrorAction SilentlyContinue | Where-Object { $_.Id -eq 'AD-GPOREP-17' }).Count -gt 0
    $has19 = @(Get-MtTest -Id 'AD-GPOREP-19' -ErrorAction SilentlyContinue | Where-Object { $_.Id -eq 'AD-GPOREP-19' }).Count -gt 0
    if ($has17 -and -not $has19) {
        try {
            $maester = Get-Module -Name Maester | Sort-Object Version -Descending | Select-Object -First 1
            $legacy = Get-Content -LiteralPath (Join-Path $maester.ModuleBase 'assets/Maester.LegacyTags.json') -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            $merged = @($legacy.Tags | Where-Object { $_.Tag -eq 'AD-GPOREP-19' -and @($_.Tests) -contains 'AD-GPOREP-17' }).Count -gt 0
        } catch { $merged = $false }
    }
    if (-not $has17 -or (-not $has19 -and -not $merged)) {
        $warning = if ($found) { ' A secret was found in the reports read. Remove it and rotate the affected credential.' }
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason "Maester must provide AD-GPOREP-17 and AD-GPOREP-19 or confirm that AD-GPOREP-17 covers both.$warning"
        return $null
    }
    if (-not $found -and $has19) {
        Add-MtTestResultDetail -Result 'This version of Maester can omit SYSVOL file read errors. Verify the files before concluding that no password was found.' -Investigate
        return $null
    }
    $ids = @('AD-GPOREP-17')
    if ($has19) { $ids += 'AD-GPOREP-19' }
    Invoke-MtNis2BuiltInCheck -Id $ids -Reading 'A pass supports the confidentiality part of point 11.6.2(b) for the SYSVOL files scanned. It means no nonempty cpassword attribute was found in XML and no listed default password was found in the XML fields or security template values checked.'
}
