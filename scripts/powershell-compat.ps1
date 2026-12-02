#Requires -Version 5.1
function Invoke-Native([string]$Name, [string[]]$Arguments) {
    $argumentMode = Get-Variable PSNativeCommandArgumentPassing -ValueOnly -ErrorAction SilentlyContinue
    if ($Arguments -contains '' -and (!$argumentMode -or $argumentMode -eq 'Legacy') -and
        (Get-Command $Name).CommandType -eq 'Application') {
        $Arguments = @($Arguments | ForEach-Object { if ($_ -ceq '') { '""' } else { $_ } })
    }
    $previousEncoding = $null
    try {
        if ($PSVersionTable.PSEdition -eq 'Desktop') {
            $previousEncoding = [Console]::OutputEncoding
            [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
        }
        $input | & $Name @Arguments
        if ($LASTEXITCODE -ne 0) { throw "$Name failed (exit code $LASTEXITCODE)." }
    } finally {
        if ($previousEncoding) { [Console]::OutputEncoding = $previousEncoding }
    }
}
function ConvertTo-Cs2OrderedJsonValue($Value) {
    if ($Value -is [Collections.IDictionary]) {
        $map = [Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
        foreach ($name in $Value.Keys) {
            $map.Add($name, (ConvertTo-Cs2OrderedJsonValue $Value[$name]))
        }
        return ,$map
    }
    if ($Value -is [array]) {
        $items = [object[]]::new($Value.Length)
        for ($i = 0; $i -lt $items.Length; $i++) {
            $items[$i] = ConvertTo-Cs2OrderedJsonValue $Value[$i]
        }
        return ,$items
    }
    return ,$Value
}
function ConvertFrom-Cs2Json {
    param([Parameter(ValueFromPipeline, Mandatory)][string]$InputObject, [switch]$AsHashtable)
    begin { $lines = [Collections.Generic.List[string]]::new() }
    process { $lines.Add($InputObject) }
    end {
        $json = $lines -join [Environment]::NewLine
        if ($PSVersionTable.PSVersion.Major -ge 7) {
            return ,(ConvertFrom-Json -InputObject $json -AsHashtable:$AsHashtable -NoEnumerate)
        }
        if (!$AsHashtable) { return ,(ConvertFrom-Json -InputObject $json) }
        Add-Type -AssemblyName System.Web.Extensions
        $serializer = [Web.Script.Serialization.JavaScriptSerializer]::new()
        $serializer.MaxJsonLength = [int]::MaxValue
        $serializer.RecursionLimit = 1024
        return ,(ConvertTo-Cs2OrderedJsonValue ($serializer.DeserializeObject($json)))
    }
}
function Get-Cs2Sha256([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ,($sha.ComputeHash($Bytes)) }
    finally { $sha.Dispose() }
}
function Invoke-Cs2RestMethod([uri]$Uri, [int]$TimeoutSec) {
    $previous = [Net.ServicePointManager]::SecurityProtocol
    try {
        if ($PSVersionTable.PSEdition -eq 'Desktop' -and [int]$previous -ne 0) {
            [Net.ServicePointManager]::SecurityProtocol = $previous -bor [Net.SecurityProtocolType]::Tls12
        }
        Invoke-RestMethod -Uri $Uri -UseBasicParsing -TimeoutSec $TimeoutSec
    } finally {
        if ($PSVersionTable.PSEdition -eq 'Desktop') {
            [Net.ServicePointManager]::SecurityProtocol = $previous
        }
    }
}
