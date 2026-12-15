function Format-MtNis2Count {
    <#
    .SYNOPSIS
    Writes a count with its noun, and a verb when one is given, agreed for zero, one or several.

    .DESCRIPTION
    The result texts of the pack's own tests say how many objects they read. This helper keeps the agreement in one
    place: no device, 1 device, 3 devices; with -Verb, no device is, 1 device is, 3 devices are.

    .EXAMPLE
    Format-MtNis2Count -Count 3 -Singular 'device' -Plural 'devices' -Verb 'is', 'are'

    Returns '3 devices are'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        # The number of objects.
        [Parameter(Mandatory)]
        [int] $Count,

        # The noun for one object, such as 'device'.
        [Parameter(Mandatory)]
        [string] $Singular,

        # The noun for several objects, such as 'devices'.
        [Parameter(Mandatory)]
        [string] $Plural,

        # The singular and plural forms of a verb that follows the noun, such as 'is', 'are'.
        [Parameter()]
        [string[]] $Verb
    )

    $text = if ($Count -eq 0) { "no $Singular" } elseif ($Count -eq 1) { "1 $Singular" } else { "$Count $Plural" }
    if ($Verb.Count -eq 2) { $text += ' ' + $(if ($Count -gt 1) { $Verb[1] } else { $Verb[0] }) }
    $text
}
