function Test-MtNis2WindowsPatchDeadline {
    <#
    .SYNOPSIS
    Runs ASD.ISM-1695 as technical evidence for point 6.6.1(a) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 6.6.1(a) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities ensure,
    through procedures, that security patches are applied within a reasonable time after they become available.
    ASD.ISM-1695 reads the Windows update rings of Microsoft Intune and passes when at least one assigned ring does
    not pause quality updates, sets a deadline for them, and its deferral, deadline and grace period add up to no
    more than `Nis2.PatchInstallDays` days. Windows workstations in that ring are set to install quality updates,
    security patches included, within the entity's period. Not that devices installed them: the check reads the
    configuration of the ring, not an installation history. Nor the other rings, nor devices updated by Windows
    Autopatch or another tool, nor other operating systems and software. On Maester 3.0, the pack also checks that
    at least one ring meeting these conditions has an inclusion assignment.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1028',
        Title = 'A Windows update ring sets an installation period within the time the entity allows (6.6.1(a))',
        Product = 'intune',
        Feature = 'device-configuration',
        Area = 'devices',
        ResourceType = 'Tenant',
        Severity = 'High',
        UserImpact = 'Medium',
        ImplementationCost = 'Low',
        Mitre = ('T1203', 'T1068'),
        Control = ('eu-2024-2690:6.6.1(a)'),
        Service = 'Graph',
        License = 'INTUNE_A',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Days from the release of a quality update by which the entity has it installed on Windows workstations.
        [MaesterParameter(Setting = 'Nis2.PatchInstallDays')]
        [ValidateRange(1, 365)]
        [int] $PatchInstallDays
    )

    if (-not $PSBoundParameters.ContainsKey('PatchInstallDays')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.PatchInstallDays is not set. Declare the number of days within which your patch management procedure has quality updates installed on Windows workstations, from 1 to 365, in maester-config.json, for example `{ "GlobalSettings": { "Nis2.PatchInstallDays": 30 } }` with your own number of days in place of 30. The Regulation sets no value, so the pack has no default.'
        return $null
    }

    $period = if ($PatchInstallDays -eq 1) { 'one day' } else { "$PatchInstallDays days" }
    $scope = 'Only the Intune rings that this connection can read are evaluated.'
    $reading = "A pass supports point 6.6.1(a) for the operating system of Windows workstations. At least one assigned update ring sets a quality update installation period of at most $period. Actual installation is not measured."

    # Maester 3.1 checks for an inclusion assignment in ASD.ISM-1695 itself.
    $mt = @(Get-Module Maester | Sort-Object Version -Descending)[0]
    if ($mt -and $mt.Version -ge [version]'3.1.0') {
        return Invoke-MtNis2BuiltInCheck -Id 'ASD.ISM-1695' -Parameter @{ MaximumInstallDelayDays = $PatchInstallDays } -Scope $scope -Reading $reading
    }
    $qualified = $false
    try {
        $rings = @(Invoke-MtGraphRequest -RelativeUri "deviceManagement/deviceConfigurations?`$filter=isof('microsoft.graph.windowsUpdateForBusinessConfiguration')&`$expand=assignments" -ApiVersion beta)
        $withoutInclusion = @(foreach ($ring in $rings) {
                $deadline = $ring.deadlineForQualityUpdatesInDays
                if ($ring.qualityUpdatesPaused -eq $true -or $null -eq $deadline) { continue }
                $total = [int]$ring.qualityUpdatesDeferralPeriodInDays + [int]$deadline + [int]$ring.deadlineGracePeriodInDays
                if ($total -gt $PatchInstallDays) { continue }
                $included = @($ring.assignments | Where-Object {
                        $type = [string]$_.target.'@odata.type'
                        $type -and $type -notmatch '(^|\.)exclusion'
                    }).Count -gt 0
                if ($included) {
                    $qualified = $true
                    break
                }
                if ($ring.assignments) { [string]$ring.displayName }
            })
    } catch {
        $status = Get-MtNis2HttpStatus -ErrorRecord $_
        if ($status -in 401, 403) { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Reading the Windows update rings was refused. The test needs DeviceManagementConfiguration.Read.All.' } else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
        return $null
    }
    $result = Invoke-MtNis2BuiltInCheck -Id 'ASD.ISM-1695' -Parameter @{ MaximumInstallDelayDays = $PatchInstallDays } -Scope $scope -Reading $reading
    if ($result -eq $true -and -not $qualified) {
        $why = 'ASD.ISM-1695 can count a ring assigned only through exclusions. Check the assignments. No ring with a confirmed inclusion meets the declared installation period.'
        if ($withoutInclusion.Count) {
            $names = @($withoutInclusion | Select-Object -First 20 | ForEach-Object { Get-MtSafeMarkdown -Text $_ }) -join ', '
            $why += "`n`nRings within the period without a confirmed inclusion (up to 20) ($names)."
        }
        Add-MtTestResultDetail -Result "Built-in check **ASD.ISM-1695** passed. $reading $scope This run requires investigation.`n`n$why" -Investigate
        return $null
    }
    return $result
}
