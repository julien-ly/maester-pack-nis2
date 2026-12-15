function ConvertTo-MtNis2UtcDate {
    <#
    .SYNOPSIS
    Returns a date of Microsoft Graph or advanced hunting as a UTC date, or nothing when there is no real date.

    .DESCRIPTION
    Microsoft Graph and advanced hunting give their dates in UTC, as text or as dates, depending on how they were
    read. This helper returns a DateTime of kind Utc. It returns nothing for an empty value, for a value that is not
    a date, and for the minimum date (0001-01-01) that Graph gives for a date that was never set.

    .EXAMPLE
    ConvertTo-MtNis2UtcDate -Value '2026-12-13T09:30:00Z'

    Returns 13 December 2026, 09:30, UTC.
    #>
    [CmdletBinding()]
    [OutputType([datetime])]
    param(
        # The value read from Microsoft Graph or advanced hunting.
        [Parameter()]
        [AllowNull()]
        [object] $Value
    )

    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { return }
    $date = $null
    if ($Value -is [datetimeoffset]) {
        $date = $Value.UtcDateTime
    } elseif ($Value -is [datetime]) {
        # Graph dates are UTC: a date read without a kind is taken as UTC, not as local time.
        $date = if ($Value.Kind -eq [System.DateTimeKind]::Unspecified) { [datetime]::SpecifyKind($Value, [System.DateTimeKind]::Utc) } else { $Value.ToUniversalTime() }
    } else {
        $parsed = [datetimeoffset]::MinValue
        $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal
        if (-not [datetimeoffset]::TryParse([string]$Value, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) { return }
        $date = $parsed.UtcDateTime
    }
    if ($date.Year -le 1) { return }
    $date
}
