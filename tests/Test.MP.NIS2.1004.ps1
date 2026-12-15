function Test-MtNis2LockoutAfterFailedSignIns {
    <#
    .SYNOPSIS
    Runs CIS.M365.5.2.3.8 with the entity's number of failed sign-ins as technical evidence for point 11.6.2(d) of the Annex to Implementing Regulation (EU) 2024/2690.

    .DESCRIPTION
    Point 11.6.2(d) asks the relevant entities to require the reset of authentication credentials and the
    blocking of users after a predefined number of unsuccessful log-in attempts. CIS.M365.5.2.3.8 reads the
    lockout threshold of Microsoft Entra smart lockout, 10 when it is not set, and passes when it is at most the
    given number. This test turns off the check's condition on the lockout duration. The Regulation sets no
    number: this test passes the entity's own, from the Nis2.LockoutThreshold setting, and is skipped when
    it gets no value. A pass supports the blocking part of 11.6.2(d) for Microsoft Entra sign-ins.
    It does not show a reset of credentials.

    .LINK
    https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj
    #>
    [MaesterTest(
        Id = 'MP.NIS2.1004',
        Title = 'The smart lockout threshold is at most the number of failed sign-ins the entity sets (11.6.2(d))',
        Product = 'entra',
        Feature = 'password-protection',
        Area = 'authentication',
        ResourceType = 'Tenant',
        Severity = 'Medium',
        UserImpact = 'Low',
        ImplementationCost = 'Low',
        Mitre = ('T1110.001', 'T1110.003'),
        Control = ('eu-2024-2690:11.6.2(d)'),
        Service = 'Graph',
        Author = 'julien-ly'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        # Failed sign-ins after which the entity blocks a user.
        [MaesterParameter(Setting = 'Nis2.LockoutThreshold')]
        [ValidateRange(1, 50)]
        [int] $LockoutThreshold
    )

    if (-not $PSBoundParameters.ContainsKey('LockoutThreshold')) {
        Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Nis2.LockoutThreshold is not set. Declare the number of failed sign-ins after which your access control policy blocks a user, from 1 to 50, in the GlobalSettings of maester-config.json: `"GlobalSettings": { "Nis2.LockoutThreshold": <attempts> }`. The Regulation sets no number, so the pack has no default.'
        return $null
    }

    # The threshold only: 0 turns off the lockout duration check, which a TestSettings entry for CIS.M365.5.2.3.8 can turn on.
    $attempts = if ($LockoutThreshold -eq 1) { '1 failed sign-in' } else { "$LockoutThreshold failed sign-ins" }
    Invoke-MtNis2BuiltInCheck -Id 'CIS.M365.5.2.3.8' -Parameter @{ MaximumLockoutThreshold = $LockoutThreshold; MinimumLockoutDurationSeconds = 0 } -Reading "A pass supports the blocking part of point 11.6.2(d) for Microsoft Entra sign-ins: the smart lockout threshold is at most $attempts."
}
