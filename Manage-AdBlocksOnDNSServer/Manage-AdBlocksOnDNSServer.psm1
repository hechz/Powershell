
<#
.Synopsis
    Manage Windows 2016 DNS Server Query Policies to block well know ad servers.
    The purpose of which is to deny queries for well known advertisment and tracking services.
.Description
    Adds Domain Query policies to block well known advertisment and tracking hosts from https://pgl.yoyo.org/adservers/serverlist.php

    A single CIM session is opened to the DNS server and reused for every call, and the server's
    existing query resolution policies are read once per run and cached. Transient WMI failures
    (for example HRESULT 0x80041033 "Shutting down", raised when the WMI provider host is recycled)
    are retried with back-off on a fresh CIM session.
.Example
    Add new Query Policies for IPv4 address from the Internet:
        Manage-AdBlocksOnDNSServer -DomainController dc-01 -ExecutionMode Interactive -Action Add -IPVersion IPv4 -AdDomainsSource Internet

    Add (or Update) IPv4 and IPv6 Query Policies in a single pass from the Internet:
        Manage-AdBlocksOnDNSServer -DomainController dc-01 -Action Update -IPVersion IPv4,IPv6 -AdDomainsSource Internet

    Add new Query Policies for IPv4 address from a new-line, or comma delimeted text file:
        Manage-AdBlocksOnDNSServer -DomainController dc-01 -ExecutionMode Interactive -Action Add -IPVersion IPv4 -AdDomainsSource Local -SourceFile C:\temp\bad-domains.txt

    Add new Query Policies for IPv4 address from a new-line, or comma delimeted text file:
        Manage-AdBlocksOnDNSServer -DomainController dc-01 -ExecutionMode Interactive -Action Add -IPVersion IPv4 -AdDomainsSource CommandLine -AdDomains doubleclick.com,googleadservices.com


    Remove query policies from the server for all domains returned:
        Manage-AdBlocksOnDNSServer -DomainController dc-02 -ExecutionMode Interactive -Action Remove -IPVersion IPv4 -AdDomainsSource Internet
    Remove query policies from the server for a specific domain by substring:
        Manage-AdBlocksOnDNSServer -DomainController dc-02 -ExecutionMode Interactive -IPVersion IPv4 -AdDomainsSource CommandLine -AdServerDomain google -Action Remove

    Verify that the policy for the given domain, or domain substing, exists, but do not return the object:
        Manage-AdBlocksOnDNSServer -DomainController dc-01 -ExecutionMode Interactive -IPVersion IPv6 -AdDomainsSource CommandLine -AdServerDomain google -Action Check
    Return the DNS Server Policy Object for the given domain, or domain substring:
        Manage-AdBlocksOnDNSServer -DomainController dc-01 -ExecutionMode Interactive -IPVersion IPv4 -AdDomainsSource CommandLine -AdServerDomain google -Action Get

    Remove every ad-block policy created by this module (other query resolution policies are left alone):
        Manage-AdBlocksOnDNSServer -DomainController dc-01 -Action Flush

.Outputs
    For -Action Get, the matching DNS Server query resolution policy objects.

.Notes
     MODULE: Microsoft.PowerShell.Profile
     AUTHOR: Matthew A. R. Sherian <msherian@marsys-llc>
#>
function Manage-AdBlocksOnDNSServer {
    [cmdletbinding()]
    param
    (
        [parameter(Mandatory=$false)] [ValidateSet('Interactive','Unattended')] [string] $ExecutionMode = 'Interactive',
        [parameter(Mandatory=$true)]  [string] $DomainController,
        [parameter(Mandatory=$true)]  [ValidateSet('Add','Remove','Get','Check','Update','Flush')] [string] $Action,
        [parameter(Mandatory=$false)] [ValidateSet('IPv4','IPv6')] [string[]] $IPVersion = 'IPv4',
        [parameter(Mandatory=$false)] [Alias('AdDomains')] [string[]] $AdServerDomain,
        [parameter(Mandatory=$false)] [ValidateSet('Internet','Local','CommandLine')] [string] $AdDomainsSource = 'Internet',
        [parameter(Mandatory=$false)] [string] $SourceFile,
        # Maximum attempts for a single DNS server call when a transient WMI error occurs.
        [parameter(Mandatory=$false)] [ValidateRange(1,20)] [int] $MaxRetries = 5
    )

    # Pass -Verbose / -Debug through to the DnsServer cmdlets (preference variables do not cross module boundaries).
    $common = @{}
    if ($PSBoundParameters.ContainsKey('Verbose')) { $common['Verbose'] = $PSBoundParameters['Verbose'] }
    if ($PSBoundParameters.ContainsKey('Debug'))   { $common['Debug']   = $PSBoundParameters['Debug'] }

    if ($ExecutionMode -eq 'Unattended') { $ProgressPreference = 'SilentlyContinue' }

    try {
        $resolved = Resolve-DnsName $DomainController -ErrorAction Stop | Where-Object { $_.Name } | Select-Object -First 1 -ExpandProperty Name
        if ($resolved) { $DomainController = $resolved.ToLower() }
    } catch {
        Write-Verbose ("Could not resolve {0} ({1}); using the name as given." -f $DomainController, $_.Exception.Message)
    }

    # -IPVersion IPv4,IPv6 handles both in one pass; each version keeps its own policy per domain.
    $IPVersion = @($IPVersion | Select-Object -Unique)
    $qTypes = @{ IPv4 = 'EQ,A'; IPv6 = 'EQ,AAAA' }

    # ---- Build the domain list (not needed for Flush) ----------------------------------------
    $domains = @()
    if ($Action -ne 'Flush')
    {
        Switch ($AdDomainsSource)
        {
            Internet
            {
                Write-Verbose "Downloading ad server list from pgl.yoyo.org"
                [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
                $raw = (Invoke-WebRequest -UseBasicParsing -ErrorAction Stop -Uri 'https://pgl.yoyo.org/adservers/serverlist.php?hostformat=plain;showintro=0').Content
                $domains = @(ConvertTo-DomainList -InputObject $raw)
            }
            Local
            {
                if (-not $SourceFile)
                {
                    Write-ColorOutput -stdout:$true -type fail -text "When using the parameter 'Local'  the parameter 'SourceFile' is required"
                    return
                }
                $domains = @(ConvertTo-DomainList -InputObject (Get-Content -Raw -ErrorAction Stop $SourceFile))
            }
            CommandLine
            {
                if (-not $AdServerDomain)
                {
                    Write-ColorOutput -stdout:$true -type fail -text "When using the parameter 'CommandLine'  the parameter 'AdServerDomain' is required"
                    return
                }
                $domains = @(ConvertTo-DomainList -InputObject ($AdServerDomain -join "`n"))
            }
        }

        # For Internet / Local sources, -AdServerDomain filters the list by substring.
        if ($AdServerDomain -and $AdDomainsSource -ne 'CommandLine')
        {
            $filters = @(ConvertTo-DomainList -InputObject ($AdServerDomain -join "`n"))
            $domains = @($domains | Where-Object { $d = $_; @($filters | Where-Object { $d.Contains($_) }).Count -gt 0 })
        }

        if ($domains.Count -eq 0)
        {
            Write-ColorOutput -stdout:$true -type fail -text "No domains to process."
            return
        }
    }

    # ---- Connect once ------------------------------------------------------------------------
    if (-not (Test-WmiService -ComputerName $DomainController))
    {
        Write-ColorOutput -stdout:$true -type fail -text "WMI service unavailable on $DomainController. Nothing was changed."
        return
    }

    $script:DnsComputerName = $DomainController
    $script:DnsCimSession   = $null
    try
    {
        Reset-DnsCimSession

        Write-Progress -Activity "On $DomainController performing action: $Action" -Status "Reading existing query resolution policies"
        $policies = Get-AdBlockPolicyCache -Common $common -MaxRetries $MaxRetries
        Write-Verbose ("{0} ad-block policies currently on {1}" -f $policies.Count, $DomainController)

        $stats = @{ Done = 0; Skipped = 0; Failed = 0 }

        if ($Action -eq 'Flush')
        {
            $names = @($policies.Keys)
            $tot = $names.Count
            $i = 0
            $sw = [Diagnostics.Stopwatch]::StartNew()
            foreach ($name in $names)
            {
                $i++
                Write-ThrottledProgress -Stopwatch $sw -Index $i -Total $tot -Activity "On $DomainController performing action: Flush" -Status "Removing $name"
                try
                {
                    Invoke-DnsCimCall -Description "Removing policy '$name'" -MaxRetries $MaxRetries -ScriptBlock {
                        param($session)
                        Remove-DnsServerQueryResolutionPolicy -CimSession $session -Name $name -Force -Confirm:$false -ErrorAction Stop @common
                    }
                    [void]$policies.Remove($name)
                    $stats.Done++
                }
                catch
                {
                    $stats.Failed++
                    Write-ColorOutput -stdout:$true -type fail -text ("Failed to remove {0}: {1}" -f $name, $_.Exception.Message)
                }
            }
            Write-Progress -Activity "On $DomainController performing action: Flush" -Completed
            Write-ColorOutput -stdout:$true -type ok -text ("Flush complete on {0}: {1} removed, {2} failed." -f $DomainController, $stats.Done, $stats.Failed)
            return
        }

        # CommandLine input may be a partial name (e.g. 'google'), so match policies by prefix there;
        # full lists from the Internet or a file are matched exactly.
        $prefixMatch = ($AdDomainsSource -eq 'CommandLine')

        $tot = $domains.Count
        $i = 0
        $sw = [Diagnostics.Stopwatch]::StartNew()
        foreach ($fqdn in $domains)
        {
            $i++
            Write-ThrottledProgress -Stopwatch $sw -Index $i -Total $tot -Activity "On $DomainController performing action: $Action on $i/$tot domains" -Status "Processing $fqdn"
            foreach ($ver in $IPVersion)
            {
                $QType = $qTypes[$ver]
                $name  = "$ver Block ADs for $fqdn"

                Switch ($Action)
                {
                    { $_ -in 'Add','Update' }
                    {
                        if ($policies.ContainsKey($name))
                        {
                            $stats.Skipped++
                            Write-Verbose "$ver Policy Entry for $fqdn already present"
                            break
                        }
                        try
                        {
                            $new = Invoke-DnsCimCall -Description "Adding policy '$name'" -MaxRetries $MaxRetries -ScriptBlock {
                                param($session)
                                Add-DnsServerQueryResolutionPolicy -CimSession $session -Name $name -Action DENY -Fqdn "EQ,*.$fqdn" -QType $QType -PassThru -ErrorAction Stop @common
                            }
                            $policies[$name] = $new
                            $stats.Done++
                            Write-ColorOutput -stdout:$true -type ok -text "Added $ver Policy Entry for $fqdn"
                        }
                        catch
                        {
                            $addError = $_
                            # A call interrupted by a WMI restart may still have been committed; check before reporting a failure.
                            $existing = $null
                            try
                            {
                                $existing = Invoke-DnsCimCall -Description "Reading policy '$name'" -MaxRetries $MaxRetries -ScriptBlock {
                                    param($session)
                                    Get-DnsServerQueryResolutionPolicy -CimSession $session -Name $name -ErrorAction Stop @common
                                }
                            } catch { }
                            if ($existing)
                            {
                                $policies[$name] = $existing
                                $stats.Skipped++
                                Write-ColorOutput -stdout:$true -type ok -text "$ver Policy Entry for $fqdn already present"
                            }else{
                                $stats.Failed++
                                Write-ColorOutput -stdout:$true -type fail -text ("Failed to add {0} Policy Entry for {1}: {2}" -f $ver, $fqdn, $addError.Exception.Message)
                            }
                        }
                    }
                    Remove
                    {
                        $found = @(Find-AdBlockPolicy -Cache $policies -Name $name -PrefixMatch:$prefixMatch)
                        if ($found.Count -eq 0)
                        {
                            $stats.Skipped++
                            Write-ColorOutput -stdout:$true -type fail -text "$ver Policy Entry Not Found for $fqdn"
                            break
                        }
                        foreach ($polName in $found.Name)
                        {
                            try
                            {
                                Invoke-DnsCimCall -Description "Removing policy '$polName'" -MaxRetries $MaxRetries -ScriptBlock {
                                    param($session)
                                    Remove-DnsServerQueryResolutionPolicy -CimSession $session -Name $polName -Force -Confirm:$false -ErrorAction Stop @common
                                }
                                [void]$policies.Remove($polName)
                                $stats.Done++
                                Write-ColorOutput -stdout:$true -type warn -text "Removed Policy Entry $polName for $fqdn"
                            }
                            catch
                            {
                                $stats.Failed++
                                Write-ColorOutput -stdout:$true -type fail -text ("Failed to remove {0}: {1}" -f $polName, $_.Exception.Message)
                            }
                        }
                    }
                    Check
                    {
                        if (@(Find-AdBlockPolicy -Cache $policies -Name $name -PrefixMatch:$prefixMatch).Count -gt 0)
                        {
                            Write-ColorOutput -stdout:$true -type ok -text "$DomainController has a $ver policy for $fqdn"
                        }else{
                            Write-ColorOutput -stdout:$true -type fail -text "$DomainController lacks a $ver policy for $fqdn"
                        }
                    }
                    Get
                    {
                        Find-AdBlockPolicy -Cache $policies -Name $name -PrefixMatch:$prefixMatch
                    }
                }
            }
        }
        Write-Progress -Activity "On $DomainController performing action: $Action" -Completed

        if ($Action -in 'Add','Update','Remove')
        {
            $verb = if ($Action -eq 'Remove') { 'removed' } else { 'added' }
            $type = if ($stats.Failed -gt 0) { 'warn' } else { 'ok' }
            Write-ColorOutput -stdout:$true -type $type -text ("{0} complete on {1}: {2} {3}, {4} skipped, {5} failed." -f $Action, $DomainController, $stats.Done, $verb, $stats.Skipped, $stats.Failed)
        }
    }
    finally
    {
        if ($script:DnsCimSession) { Remove-CimSession -CimSession $script:DnsCimSession -ErrorAction SilentlyContinue }
        $script:DnsCimSession = $null
    }
}

# ---- Private helpers ---------------------------------------------------------------------------

# HRESULTs / messages that indicate the remote WMI provider was busy, recycled or unreachable.
#   0x80041033 WBEM_E_SHUTTING_DOWN      0x80041006 WBEM_E_OUT_OF_MEMORY
#   0x80041032 WBEM_E_CALL_CANCELLED     0x80041001 WBEM_E_FAILED (often seen during provider restarts)
#   0x800706BA RPC server unavailable    0x800706BE RPC call failed
#   0x80338xxx WinRM transport errors
$script:TransientCimErrorPattern = '0x80041033|0x80041006|0x80041032|0x80041001|0x800706BA|0x800706BE|0x80338[0-9A-F]{3}|Shutting down|quota violation|RPC server is unavailable|WinRM cannot complete'

$script:AdBlockPolicyNamePattern = '^IPv[46] Block ADs for '

function Reset-DnsCimSession {
    if ($script:DnsCimSession) { Remove-CimSession -CimSession $script:DnsCimSession -ErrorAction SilentlyContinue }
    $script:DnsCimSession = $null
    try
    {
        $script:DnsCimSession = New-CimSession -ComputerName $script:DnsComputerName -ErrorAction Stop
    }
    catch
    {
        Write-Verbose ("WSMan CIM session to {0} failed ({1}); falling back to DCOM." -f $script:DnsComputerName, $_.Exception.Message)
        $script:DnsCimSession = New-CimSession -ComputerName $script:DnsComputerName -SessionOption (New-CimSessionOption -Protocol Dcom) -ErrorAction Stop
    }
}

function Test-TransientCimError {
    param([System.Management.Automation.ErrorRecord] $ErrorRecord)
    $text = '{0} {1} {2} {3}' -f $ErrorRecord.FullyQualifiedErrorId, $ErrorRecord.CategoryInfo.Category, $ErrorRecord.Exception.Message, $(if ($ErrorRecord.Exception.InnerException) { $ErrorRecord.Exception.InnerException.Message })
    return ($text -match $script:TransientCimErrorPattern -or $ErrorRecord.CategoryInfo.Category -eq 'ResourceUnavailable')
}

function Invoke-DnsCimCall {
    # Runs $ScriptBlock with the shared CIM session as its first argument, retrying transient WMI
    # failures with exponential back-off and a fresh session.
    param(
        [Parameter(Mandatory=$true)] [scriptblock] $ScriptBlock,
        [Parameter(Mandatory=$true)] [string] $Description,
        [int] $MaxRetries = 5
    )
    for ($attempt = 1; ; $attempt++)
    {
        try
        {
            return (& $ScriptBlock $script:DnsCimSession)
        }
        catch
        {
            if ($attempt -ge $MaxRetries -or -not (Test-TransientCimError -ErrorRecord $_)) { throw }
            $delay = [int][Math]::Min(30, [Math]::Pow(2, $attempt))
            Write-Warning ("{0} hit a transient WMI error (attempt {1}/{2}): {3} Retrying in {4}s on a new CIM session." -f $Description, $attempt, $MaxRetries, $_.Exception.Message, $delay)
            Start-Sleep -Seconds $delay
            try { Reset-DnsCimSession } catch { Write-Verbose ("Reconnect failed: {0}" -f $_.Exception.Message) }
        }
    }
}

function Get-AdBlockPolicyCache {
    # Reads the server's query resolution policies once and returns those created by this module,
    # keyed by name (case-insensitive).
    param([hashtable] $Common = @{}, [int] $MaxRetries = 5)
    try
    {
        $all = Invoke-DnsCimCall -Description "Reading query resolution policies" -MaxRetries $MaxRetries -ScriptBlock {
            param($session)
            Get-DnsServerQueryResolutionPolicy -CimSession $session -ErrorAction Stop @Common
        }
    }
    catch
    {
        # A server with no policies at all may report "not found" rather than returning nothing.
        if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { throw }
        $all = @()
    }
    $cache = New-Object 'System.Collections.Hashtable' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($p in @($all))
    {
        if ($p -and $p.Name -match $script:AdBlockPolicyNamePattern) { $cache[$p.Name] = $p }
    }
    return $cache
}

function Find-AdBlockPolicy {
    param([hashtable] $Cache, [string] $Name, [switch] $PrefixMatch)
    if (-not $PrefixMatch)
    {
        if ($Cache.ContainsKey($Name)) { $Cache[$Name] }
        return
    }
    foreach ($key in @($Cache.Keys))
    {
        if ($key.StartsWith($Name, [StringComparison]::OrdinalIgnoreCase)) { $Cache[$key] }
    }
}

function ConvertTo-DomainList {
    # Normalises a block of text (lines, or comma / semicolon / pipe / space separated) into a
    # de-duplicated list of lower-case domain names. HTML lines and '#' comments are dropped.
    param([string] $InputObject)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($line in ($InputObject -split "`r?`n"))
    {
        if ($line -match '<|>') { continue }
        $line = ($line -split '#', 2)[0]
        foreach ($token in ($line -split '[,;|\s]+'))
        {
            $d = $token.Trim().TrimEnd('.').ToLowerInvariant()
            if ($d -and $d -match '^[a-z0-9_*.-]+$' -and $seen.Add($d)) { $d }
        }
    }
}

function Write-ThrottledProgress {
    # Write-Progress is expensive in Windows PowerShell 5.1; update at most every 250 ms.
    param([Diagnostics.Stopwatch] $Stopwatch, [int] $Index, [int] $Total, [string] $Activity, [string] $Status)
    if ($Index -eq 1 -or $Index -eq $Total -or $Stopwatch.ElapsedMilliseconds -ge 250)
    {
        $pct = if ($Total -gt 0) { [int](($Index / $Total) * 100) } else { 0 }
        Write-Progress -Activity $Activity -Status $Status -PercentComplete $pct
        $Stopwatch.Restart()
    }
}

function Write-ColorOutput{
param(
                [parameter(Mandatory=$true)]
                [ValidateSet('ok','warn','fail')]    $type,
                [parameter(Mandatory=$true, ValueFromPipeline=$true)] $text,
                $stdout

)
                $ofg=$host.ui.RawUI.ForegroundColor
                switch ($type){
                                "ok"   {$host.ui.RawUI.ForegroundColor="Green"}
                                "warn" {$host.ui.RawUI.ForegroundColor="Yellow"}
                                "fail" {$host.ui.RawUI.ForegroundColor="Red"}
                }

                if ($stdout){ Write-Host $text }else {Write-Output $text}
                $host.ui.RawUI.ForegroundColor=$ofg
}

function Test-WmiService {
    <#
    .SYNOPSIS
        Tests if the WMI (Winmgmt) service is running and healthy on a local or remote computer.
    .DESCRIPTION
        Checks the status of the Winmgmt (WMI) service and attempts a simple WMI query to verify functionality, using the provided computer name (DomainController argument).
    .PARAMETER ComputerName
        The name of the computer to test WMI on. Defaults to 'localhost'.
    .OUTPUTS
        [bool] True if WMI is running and responsive, otherwise False.
    #>
    param(
        [string]$ComputerName = 'localhost'
    )
    try {
        $service = Get-Service -Name 'Winmgmt' -ComputerName $ComputerName -ErrorAction Stop
        if ($service.Status -ne 'Running') {
            Write-Verbose "WMI service is not running on $ComputerName. Attempting to start it."
            try {
                # Start-Service has no -ComputerName parameter; piping the remote ServiceController targets the remote host.
                $service | Start-Service -ErrorAction Stop
                $service.WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
                $service.Refresh()
                if ($service.Status -eq 'Running') {
                    Write-Verbose "WMI service started successfully on $ComputerName."
                } else {
                    Write-Verbose "Failed to start WMI service on $ComputerName."
                    return $false
                }
            } catch {
                Write-Verbose ("Failed to start WMI service on {0}: {1}" -f $ComputerName, $_)
                return $false
            }
        }
        # Try a simple WMI query
        $null = Get-WmiObject -Class Win32_OperatingSystem -ComputerName $ComputerName -ErrorAction Stop
        return $true
    } catch {
        Write-Verbose ("WMI service test failed on {0}: {1}" -f $ComputerName, $_)
        return $false
    }
}

Export-ModuleMember -Function Manage-AdBlocksOnDNSServer,Test-WmiService
