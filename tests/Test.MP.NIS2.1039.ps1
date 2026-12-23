function Test-MtNis2AppCertificateValidity {
    <#
    .SYNOPSIS
    Runs MT.1198 as technical evidence for point 9.2(c) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 9.2(c) of the Annex to Implementing Regulation (EU) 2024/2690 asks that the relevant entities establish in
    their cryptography policy their approach to key management, including activation and deactivation dates, so that
    keys can only be used for a set period. MT.1198 reads the certificates (`keyCredentials`) of every app
    registration and lists those whose validity period is longer than `Nis2.AppCertificateValidityDays` days;
    expired certificates are not listed, and with no certificate the check passes. Certificates of app registrations
    can be used only for a set period: one method of 9.2(c)(xii), for one kind of key. Not the certificates of
    enterprise applications, nor secrets, nor other keys. Point 9.2(c) says what the policy establishes on key
    management. The check shows one method in force, for one kind of key: reading it as evidence for 9.2(c) is ours.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1039',
        Title = 'No app registration certificate is valid for longer than the number of days the entity sets (9.2(c))',
        Product = 'entra',
        Feature = 'applications',
        Area = 'applications',
        ResourceType = 'Application',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Medium',
        Mitre = 'T1649',
        Control = ('eu-2024-2690:9.2(c)'),
        Service = 'Graph',
        LongRunning,
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Days of validity beyond which your key management policy does not allow a certificate of an app registration.
        [MaesterParameter(Setting = 'Nis2.AppCertificateValidityDays')]
        [ValidateRange(1, 3650)]
        [int] $AppCertificateValidityDays
    )

    if (-not $PSBoundParameters.ContainsKey('AppCertificateValidityDays')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.AppCertificateValidityDays is not set. Declare the number of days of validity beyond which your key management policy does not allow a certificate of an app registration, from 1 to 3650, in maester-config.json, for example `{ "GlobalSettings": { "Nis2.AppCertificateValidityDays": 30 } }` with your own number of days in place of 30. The Regulation sets no value, so the pack has no default.'
        return $null
    }

    # MT.1198 passes when there is no certificate to read: the test is skipped instead. The request is cached for the check.
    try {
        $apps = @(Invoke-MtGraphRequest -RelativeUri 'applications?$select=id,displayName,appId,keyCredentials' -ErrorAction Stop)
    } catch {
        $status = Get-MtNis2HttpStatus -ErrorRecord $_
        if ($status -in 401, 403 -or (-not $status -and [string]$_ -match 'Forbidden|Unauthorized|Access (is )?denied|Authorization_RequestDenied|\b(401|403)\b')) {
            Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Access to app registrations was denied. See Permissions in the pack README.'
        } else { Add-MtTestResultDetail -SkippedBecause Error -SkippedError $_ }
        return $null
    }
    $now = (Get-Date).ToUniversalTime()
    $current = @($apps | ForEach-Object { $_.keyCredentials } | Where-Object { $_.startDateTime -and $_.endDateTime -and ([datetime]$_.endDateTime).ToUniversalTime() -ge $now })
    if ($current.Count -eq 0) {
        Add-MtTestResultDetail -SkippedBecause NotApplicable
        return $null
    }

    $period = if ($AppCertificateValidityDays -eq 1) { 'one day' } else { "$AppCertificateValidityDays days" }
    Invoke-MtNis2BuiltInCheck -Id 'MT.1198' -Parameter @{ MaximumValidityDays = $AppCertificateValidityDays } -Reading "A pass supports point 9.2(c)(xii) for the certificates of app registrations: none is valid for longer than $period."
}
