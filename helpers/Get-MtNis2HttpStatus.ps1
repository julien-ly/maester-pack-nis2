function Get-MtNis2HttpStatus {
    <#
    .SYNOPSIS
    Returns the HTTP status code from a Microsoft Graph, Azure Resource Graph or Azure Resource Manager error.

    .DESCRIPTION
    The pack uses this code to distinguish access denials (401 or 403) from other errors.
    For a Maester result containing several error records, the function reads the first one.

    It checks Response.StatusCode and then StatusCode on the exception and up to five inner exceptions.
    Get-MtGroupMember retains the Microsoft Graph error as an inner exception. If no structured status is
    available, the function checks the messages that Maester writes for Graph batch requests and Azure
    Resource Graph queries. It returns 0 when no status is available, for example after a timeout.

    .EXAMPLE
    try { Invoke-MtGraphRequest -RelativeUri 'users' } catch { $code = Get-MtNis2HttpStatus -ErrorRecord $_ }

    If Microsoft Graph responds with HTTP 403, $code contains 403.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        # The caught error or the array of error records from a Maester result.
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $ErrorRecord
    )

    $record = @($ErrorRecord) | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | Select-Object -First 1
    if (-not $record) { return 0 }

    # Prefer structured status codes, including those on inner exceptions.
    $exceptions = [System.Collections.Generic.List[object]]::new()
    $e = $record.Exception
    while ($e -and $exceptions.Count -lt 6) { $exceptions.Add($e); $e = $e.InnerException }
    foreach ($ex in $exceptions) {
        $values = @(
            if ($ex.PSObject.Properties['Response'] -and $null -ne $ex.Response -and $ex.Response.PSObject.Properties['StatusCode']) { $ex.Response.StatusCode }
            if ($ex.PSObject.Properties['StatusCode']) { $ex.StatusCode }
        )
        foreach ($value in $values) {
            if ($null -eq $value) { continue }
            $code = 0
            try { $code = [int]$value } catch { try { $code = [int][System.Net.HttpStatusCode][string]$value } catch { $code = 0 } }
            if ($code -ge 100 -and $code -le 599) { return $code }
        }
    }

    # Fall back to the two Maester messages that include a status code.
    $text = (@($exceptions | ForEach-Object { [string]$_.Message }) + @([string]$record.ErrorDetails.Message)) -join "`n"
    if ($text -match "Graph batch request for '[^']*' failed with status (\d{3})") { return [int]$Matches[1] }
    if ($text -match 'Error querying Azure Resource Graph\. Status code: (\d{3})') { return [int]$Matches[1] }
    return 0
}
