function Test-MtNis2AttackSimulationCompleted {
    <#
    .SYNOPSIS
    Reads the tenant as technical evidence for point 8.1.3 of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 8.1.3 asks the relevant entities to test their awareness raising programme in terms of effectiveness,
    where appropriate, and update and offer it at planned intervals. The test lists the simulations of Attack
    simulation training and passes when at least one has the status succeeded and a completion date within the last
    Nis2.AttackSimulationIntervalDays days. A simulation that is running, scheduled, canceled or failed does not
    count. Reading the simulations needs the Microsoft Graph permission AttackSimulation.Read.All, which
    Connect-Maester does not ask for: without it, the test is skipped. The entity tested how its users react to a
    simulated attack within its period. Not what the simulation showed, nor the rest of the awareness programme, nor
    training outside Microsoft Defender for Office 365. The point asks that the awareness programme be tested for
    effectiveness. The test reads that a simulated attack completed: reading a simulation in place of a test of the
    effectiveness of the programme is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1045',
        Title = 'An attack simulation completed within the number of days the entity sets (8.1.3)',
        Product = 'defender',
        Feature = 'anti-phishing',
        Area = 'email-protection',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1566',
        Control = ('eu-2024-2690:8.1.3'),
        Service = 'Graph',
        License = 'THREAT_INTELLIGENCE',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Days within which the entity's awareness programme runs an attack simulation.
        [MaesterParameter(Setting = 'Nis2.AttackSimulationIntervalDays')]
        [ValidateRange(1, 730)]
        [int] $AttackSimulationIntervalDays
    )

    if (-not $PSBoundParameters.ContainsKey('AttackSimulationIntervalDays')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.AttackSimulationIntervalDays is not set. Declare the number of days within which your awareness programme runs an attack simulation, from 1 to 730, in maester-config.json, for example `{ "GlobalSettings": { "Nis2.AttackSimulationIntervalDays": 30 } }` with your own number of days in place of 30. The Regulation sets no value, so the pack has no default.'
        return $null
    }

    $period = if ($AttackSimulationIntervalDays -eq 1) { 'day' } else { "$AttackSimulationIntervalDays days" }
    try {
        $simulations = @(Invoke-MtGraphRequest -RelativeUri 'security/attackSimulation/simulations' -Select 'displayName', 'status', 'completionDateTime')
    } catch {
        $status = Get-MtNis2HttpStatus -ErrorRecord $_
        if ($status -in 401, 403 -or (-not $status -and [string]$_ -match '\b(401|403)\b|Forbidden|Unauthorized|Authorization_RequestDenied|privileges|Access (is )?denied|does not contain valid permissions|does not have valid roles|InsufficientPermissions')) { Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Reading attack simulations needs the Microsoft Graph permission AttackSimulation.Read.All, which Connect-Maester does not ask for. Delegated, consent it once for the app that Maester signs in with, for example with `Connect-MgGraph -Scopes ((Get-MtGraphScope) + ''AttackSimulation.Read.All'')`; app-only, give it to the app.' } else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
        return $null
    }

    $now = (Get-Date).ToUniversalTime()
    $since = $now.AddDays(-$AttackSimulationIntervalDays)
    # Only a simulation that succeeded counts, not one that is running, scheduled, canceled or failed.
    $done = @(foreach ($s in $simulations) {
            $completed = ConvertTo-MtNis2UtcDate -Value $s.completionDateTime
            if ([string]$s.status -eq 'succeeded' -and $completed -and $completed -ge $since -and $completed -le $now) {
                [pscustomobject]@{ Name = [string]$s.displayName; Completed = $completed }
            }
        })
    $lead = "A pass supports point 8.1.3 for one way of testing the awareness programme: an attack simulation completed within the last $period. Systems and services outside this Microsoft 365 tenant are not read."
    if ($done.Count -gt 0) {
        $table = "| Simulation | Completed (UTC) |`n| --- | --- |`n"
        foreach ($s in @($done | Sort-Object Completed -Descending | Select-Object -First 10)) { $table += "| $(Get-MtSafeMarkdown -Text $s.Name) | $($s.Completed.ToString('yyyy-MM-dd')) |`n" }
        Add-MtTestResultDetail -Result "$lead`n`nWell done. $(Format-MtNis2Count -Count $done.Count -Singular 'attack simulation' -Plural 'attack simulations') completed within the last $period (10 at most below).`n`n$table"
        return $true
    }
    $previous = @(foreach ($s in $simulations) {
            $completed = ConvertTo-MtNis2UtcDate -Value $s.completionDateTime
            if ([string]$s.status -eq 'succeeded' -and $completed -and $completed -le $now) { $completed }
        }) | Sort-Object -Descending | Select-Object -First 1
    $last = if ($previous) { " The last one that succeeded completed on $($previous.ToString('yyyy-MM-dd')) (UTC)." } else { ' None has succeeded yet.' }
    Add-MtTestResultDetail -Result "$lead This run is not a pass.`n`nNo attack simulation completed within the last $period, out of $(Format-MtNis2Count -Count $simulations.Count -Singular 'simulation' -Plural 'simulations') listed.$last"
    return $false
}
