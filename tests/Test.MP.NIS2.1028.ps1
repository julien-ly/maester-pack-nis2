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
    Autopatch or another tool, nor other operating systems and software. A ring assigned only through an exclusion
    is counted as assigned in Maester 3.0.0. The point asks that patches be applied within a reasonable time. The
    check reads the deferral, deadline and grace period configured in the rings, not the updates installed: reading
    the configured period in place of the patches applied is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1028',
        Title = 'A Windows update ring installs quality updates within the number of days the entity sets (6.6.1(a))',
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
    Invoke-MtNis2BuiltInCheck -Id 'ASD.ISM-1695' -Parameter @{ MaximumInstallDelayDays = $PatchInstallDays } -Scope 'Devices that Microsoft Intune does not manage, and systems outside this Microsoft 365 tenant, are not read.' -Reading "A pass supports point 6.6.1(a) for the operating system of Windows workstations: at least one assigned update ring makes them install quality updates within $period."
}
