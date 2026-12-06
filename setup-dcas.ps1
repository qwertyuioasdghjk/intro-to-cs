[CmdletBinding(SupportsShouldProcess = $true)]
param()

$ErrorActionPreference = "Stop"
$ProjectRoot = [System.IO.Path]::GetFullPath($PSScriptRoot)
$ConfigPath = Join-Path $ProjectRoot "dcas-setup.json"
$DefaultAnvilKey = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"

function Resolve-ProjectPath {
    param([Parameter(Mandatory = $true)][string]$RelativePath)

    if ([System.IO.Path]::IsPathRooted($RelativePath)) {
        throw "Configured paths must be relative to the project root: $RelativePath"
    }

    $resolved = [System.IO.Path]::GetFullPath((Join-Path $ProjectRoot $RelativePath))
    $rootPrefix = $ProjectRoot.TrimEnd([System.IO.Path]::DirectorySeparatorChar) +
        [System.IO.Path]::DirectorySeparatorChar
    if (-not $resolved.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Configured path escapes the project root: $RelativePath"
    }
    return $resolved
}

function Test-TcpPort {
    param(
        [Parameter(Mandatory = $true)][string]$HostName,
        [Parameter(Mandatory = $true)][int]$Port
    )

    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $connect = $client.BeginConnect($HostName, $Port, $null, $null)
        if (-not $connect.AsyncWaitHandle.WaitOne(500)) {
            return $false
        }
        $client.EndConnect($connect)
        return $true
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

function Get-RpcChainId {
    param([Parameter(Mandatory = $true)][string]$RpcUrl)

    $body = '{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}'
    $response = Invoke-RestMethod -Method Post -Uri $RpcUrl `
        -ContentType "application/json" -Body $body -TimeoutSec 5
    if (-not $response.result -or $response.error) {
        throw "The blockchain RPC did not return a valid eth_chainId response."
    }
    return [Convert]::ToInt64(([string]$response.result).Substring(2), 16)
}

function Wait-ForRpc {
    param(
        [Parameter(Mandatory = $true)][string]$RpcUrl,
        [Parameter(Mandatory = $true)][long]$ExpectedChainId,
        [int]$TimeoutSeconds = 60
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        try {
            $actualChainId = Get-RpcChainId -RpcUrl $RpcUrl
            if ($actualChainId -ne $ExpectedChainId) {
                throw "RPC chain ID is $actualChainId, but setup.json specifies $ExpectedChainId."
            }
            return
        } catch {
            if ($_.Exception.Message -like "RPC chain ID is *") {
                throw
            }
            Start-Sleep -Seconds 1
        }
    }
    $rpcUri = [Uri]$RpcUrl
    throw "Blockchain RPC did not become ready at $($rpcUri.Scheme)://$($rpcUri.Authority). Check the RPC URL and network."
}

function Test-IpfsApi {
    param([Parameter(Mandatory = $true)][string]$ApiUrl)

    $response = Invoke-RestMethod -Method Post -Uri "$($ApiUrl.TrimEnd('/'))/api/v0/id" `
        -TimeoutSec 5
    if (-not $response.ID) {
        throw "Kubo responded, but did not return a peer ID."
    }
}

function Set-EnvFileValues {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$Values
    )

    if (Test-Path -LiteralPath $Path) {
        $existing = [System.IO.File]::ReadAllText($Path)
        $newline = if ($existing.Contains("`r`n")) { "`r`n" } else { "`n" }
        $lines = [System.Collections.Generic.List[string]]::new()
        foreach ($line in ($existing -split "\r?\n")) {
            $lines.Add($line)
        }
    } else {
        $newline = "`r`n"
        $lines = [System.Collections.Generic.List[string]]::new()
    }

    foreach ($name in $Values.Keys) {
        $pattern = "^\s*" + [Regex]::Escape([string]$name) + "\s*="
        $found = $false
        for ($index = 0; $index -lt $lines.Count; $index++) {
            if ($lines[$index] -match $pattern) {
                $lines[$index] = "$name=$($Values[$name])"
                $found = $true
            }
        }
        if (-not $found) {
            $lines.Add("$name=$($Values[$name])")
        }
    }

    $content = [string]::Join($newline, $lines)
    if (-not $content.EndsWith($newline)) {
        $content += $newline
    }
    $temporaryPath = "$Path.tmp"
    [System.IO.File]::WriteAllText(
        $temporaryPath,
        $content,
        (New-Object System.Text.UTF8Encoding($false))
    )
    Move-Item -LiteralPath $temporaryPath -Destination $Path -Force | Out-Null
}

if (-not (Test-Path -LiteralPath $ConfigPath)) {
    throw "Missing configuration file: $ConfigPath"
}

try {
    $config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
} catch {
    throw "Could not read dcas-setup.json: $($_.Exception.Message)"
}

foreach ($field in @(
    "rpc_url", "chain_id", "host_port", "anvil_host", "anvil_port",
    "deployer_private_key", "contract_target", "env_file",
    "host_launcher", "start_local_anvil", "launch_host_after_setup", "ipfs"
)) {
    if ($null -eq $config.PSObject.Properties[$field]) {
        throw "dcas-setup.json is missing the '$field' setting."
    }
}
foreach ($field in @("enabled", "api_url")) {
    if ($null -eq $config.ipfs.PSObject.Properties[$field]) {
        throw "dcas-setup.json is missing the 'ipfs.$field' setting."
    }
}

if ([string]$config.deployer_private_key -notmatch "^0x[0-9a-fA-F]{64}$") {
    throw "deployer_private_key must be a 0x-prefixed 32-byte hexadecimal key."
}
if (-not ($config.start_local_anvil -is [bool]) -or
    -not ($config.launch_host_after_setup -is [bool]) -or
    -not ($config.ipfs.enabled -is [bool])) {
    throw "start_local_anvil, launch_host_after_setup, and ipfs.enabled must be JSON booleans."
}
if ([long]$config.chain_id -le 0 -or [int]$config.anvil_port -lt 1 -or [int]$config.anvil_port -gt 65535) {
    throw "chain_id and anvil_port must be valid positive values."
}
$hostPort = [int]$config.host_port
if ($hostPort -lt 1 -or $hostPort -gt 65535 -or $hostPort -eq [int]$config.anvil_port) {
    throw "host_port must be between 1 and 65535 and must not match the Anvil RPC port."
}
if ([string]$config.contract_target -notmatch "^(.+\.sol):([A-Za-z_][A-Za-z0-9_]*)$") {
    throw "contract_target must use the format path/to/Contract.sol:ContractName."
}

$contractSource = Resolve-ProjectPath -RelativePath $Matches[1]
$envPath = Resolve-ProjectPath -RelativePath ([string]$config.env_file)
$hostLauncher = Resolve-ProjectPath -RelativePath ([string]$config.host_launcher)
if (-not (Test-Path -LiteralPath $contractSource -PathType Leaf)) {
    throw "Contract source file was not found: $contractSource"
}
if (-not (Test-Path -LiteralPath $hostLauncher -PathType Leaf)) {
    throw "Host launcher was not found: $hostLauncher"
}

$rpcUri = $null
if (-not [Uri]::TryCreate([string]$config.rpc_url, [UriKind]::Absolute, [ref]$rpcUri)) {
    throw "rpc_url must be an absolute HTTP URL."
}
if ($rpcUri.Scheme -notin @("http", "https") -or $rpcUri.UserInfo -or $rpcUri.Query -or $rpcUri.Fragment) {
    throw "rpc_url must be an HTTP(S) endpoint without embedded credentials, query, or fragment."
}

$anvilHost = [string]$config.anvil_host
$isLoopback = $anvilHost -eq "localhost" -or $anvilHost -eq "127.0.0.1"
$rpcIsLoopback = $rpcUri.DnsSafeHost -eq "localhost" -or $rpcUri.DnsSafeHost -eq "127.0.0.1"
$startLocalAnvil = [bool]$config.start_local_anvil
if ($startLocalAnvil) {
    if (-not $isLoopback -or $rpcUri.Scheme -ne "http") {
        throw "For safety, locally started Anvil must bind to localhost or 127.0.0.1."
    }
    if ($rpcUri.DnsSafeHost -ne $anvilHost -or $rpcUri.Port -ne [int]$config.anvil_port) {
        throw "With start_local_anvil enabled, rpc_url must match anvil_host and anvil_port."
    }
} elseif (-not $rpcIsLoopback -and $rpcUri.Scheme -ne "https") {
    throw "Use HTTPS for non-loopback blockchain RPC endpoints."
}
if (-not $startLocalAnvil -and
    [string]$config.deployer_private_key -eq $DefaultAnvilKey -and
    -not $rpcIsLoopback) {
    throw "The default Anvil test key must never be used on a public RPC. Use local Anvil or configure a separate test key."
}

$ipfsEnabled = [bool]$config.ipfs.enabled
$ipfsApiUrl = ""
if ($ipfsEnabled) {
    $ipfsUri = $null
    if (-not [Uri]::TryCreate([string]$config.ipfs.api_url, [UriKind]::Absolute, [ref]$ipfsUri) -or
        $ipfsUri.Scheme -ne "http" -or
        $ipfsUri.UserInfo -or $ipfsUri.Query -or $ipfsUri.Fragment -or
        $ipfsUri.AbsolutePath -notin @("", "/") -or
        -not ($ipfsUri.DnsSafeHost -eq "localhost" -or $ipfsUri.DnsSafeHost -eq "127.0.0.1")) {
        throw "When IPFS is enabled, ipfs.api_url must be a loopback Kubo base URL, e.g. http://127.0.0.1:5001."
    }
    if ($ipfsUri.Port -in @($hostPort, [int]$config.anvil_port)) {
        throw "The Kubo API port must not collide with the DCAS host port $hostPort or Anvil."
    }
    $ipfsApiUrl = [string]$config.ipfs.api_url
}

if ($WhatIfPreference) {
    Write-Host "Setup plan:"
    Write-Host "  RPC: $($rpcUri.Scheme)://$($rpcUri.Authority), chain ID $($config.chain_id)"
    Write-Host "  DCAS host port: $hostPort"
    Write-Host "  Contract: $($config.contract_target)"
    Write-Host "  Update .env while preserving existing unrelated entries."
    Write-Host "  IPFS pinning: $(if ($ipfsEnabled) { $ipfsApiUrl } else { 'disabled' })"
    Write-Host "  Launch host: $([bool]$config.launch_host_after_setup)"
    return
}

if ($startLocalAnvil -and
    -not (Test-TcpPort -HostName $anvilHost -Port ([int]$config.anvil_port)) -and
    -not (Get-Command "anvil" -ErrorAction SilentlyContinue)) {
    throw "Anvil was not found on PATH. Install Foundry, then retry."
}
$forgeCommand = Get-Command "forge" -ErrorAction SilentlyContinue
if (-not $forgeCommand) {
    throw "Foundry's forge command was not found on PATH. Install Foundry, then retry."
}
if ([bool]$config.launch_host_after_setup -and
    -not (Get-Command "cloudflared" -ErrorAction SilentlyContinue)) {
    throw "cloudflared is not on PATH. Install Cloudflare Tunnel before enabling launch_host_after_setup."
}
if ([bool]$config.launch_host_after_setup -and (Test-TcpPort -HostName "127.0.0.1" -Port $hostPort)) {
    throw "Port $hostPort is already in use. Stop the existing host using that port before setup so the new .env configuration is loaded."
}
if ([bool]$config.launch_host_after_setup -and
    $hostPort -ne 5000 -and
    (Test-TcpPort -HostName "127.0.0.1" -Port 5000)) {
    $defaultHostIsDcas = $false
    try {
        $defaultHostHealth = Invoke-RestMethod -Uri "http://127.0.0.1:5000/api/health" -TimeoutSec 2
        $defaultHostIsDcas = $defaultHostHealth.status -eq "ok"
    } catch {
        $defaultHostIsDcas = $false
    }
    if ($defaultHostIsDcas) {
        throw "A DCAS server is still running on port 5000. Stop it before launching on port $hostPort to avoid two servers using the same storage and database."
    }
}

if ($startLocalAnvil -and
    -not (Test-TcpPort -HostName $anvilHost -Port ([int]$config.anvil_port))) {
    if (-not $PSCmdlet.ShouldProcess("$anvilHost`:$($config.anvil_port)", "Start local Anvil")) {
        throw "Starting Anvil was not approved."
    }
    $anvilCommand = Get-Command "anvil" -ErrorAction Stop
    $quotedAnvilPath = $anvilCommand.Source.Replace("'", "''")
    $anvilExpression = "& '$quotedAnvilPath' --host '$anvilHost' --port $([int]$config.anvil_port) --chain-id $([long]$config.chain_id)"
    $encodedAnvilCommand = [Convert]::ToBase64String(
        [System.Text.Encoding]::Unicode.GetBytes($anvilExpression)
    )
    Start-Process -FilePath "powershell.exe" `
        -ArgumentList @("-NoExit", "-EncodedCommand", $encodedAnvilCommand) `
        -WorkingDirectory $ProjectRoot
}

Wait-ForRpc -RpcUrl ([string]$config.rpc_url) -ExpectedChainId ([long]$config.chain_id)

if ($ipfsEnabled) {
    try {
        Test-IpfsApi -ApiUrl $ipfsApiUrl
    } catch {
        throw "Kubo API check failed at $ipfsApiUrl. Confirm Kubo is running and accessible without authentication; DCAS's IPFS client does not send an API auth token. $($_.Exception.Message)"
    }
}

if (-not $startLocalAnvil -and
    -not $rpcIsLoopback) {
    $confirmation = Read-Host "This will deploy a contract to $($rpcUri.Scheme)://$($rpcUri.Authority). Type DEPLOY to continue"
    if ($confirmation -cne "DEPLOY") {
        throw "Deployment cancelled."
    }
}

$forgeOutput = @(& $forgeCommand.Source "create" ([string]$config.contract_target) `
    "--broadcast" "--rpc-url" ([string]$config.rpc_url) `
    "--private-key" ([string]$config.deployer_private_key) 2>&1)
$forgeExitCode = $LASTEXITCODE
$forgeText = [string]::Join([Environment]::NewLine, @($forgeOutput | ForEach-Object { "$_" }))
$forgeText = $forgeText.Replace([string]$config.deployer_private_key, "[redacted]")
$forgeText = $forgeText.Replace([string]$config.rpc_url, "$($rpcUri.Scheme)://$($rpcUri.Authority)")
if ($forgeExitCode -ne 0) {
    throw "forge create failed with exit code $forgeExitCode.`n$forgeText"
}
$deployment = [Regex]::Match($forgeText, "Deployed to:\s*(0x[a-fA-F0-9]{40})")
if (-not $deployment.Success) {
    throw "forge create completed, but its output did not include a 'Deployed to:' contract address.`n$forgeText"
}
$contractAddress = $deployment.Groups[1].Value

$codeRequest = @{
    jsonrpc = "2.0"
    method = "eth_getCode"
    params = @($contractAddress, "latest")
    id = 2
} | ConvertTo-Json -Compress
$codeResponse = Invoke-RestMethod -Method Post -Uri ([string]$config.rpc_url) `
    -ContentType "application/json" -Body $codeRequest -TimeoutSec 10
if (-not $codeResponse.result -or $codeResponse.result -eq "0x") {
    throw "No contract bytecode was found at $contractAddress on the configured chain."
}

$envValues = [ordered]@{
    DCAS_BLOCKCHAIN_RPC_URL = [string]$config.rpc_url
    DCAS_BLOCKCHAIN_CHAIN_ID = [string]$config.chain_id
    DCAS_BLOCKCHAIN_CONTRACT_ADDRESS = $contractAddress
    DCAS_BLOCKCHAIN_PRIVATE_KEY = [string]$config.deployer_private_key
    DCAS_HOST_PORT = [string]$hostPort
    DCAS_IPFS_API_URL = $ipfsApiUrl
}
if ($PSCmdlet.ShouldProcess($envPath, "Update blockchain and IPFS settings while preserving other .env lines")) {
    Set-EnvFileValues -Path $envPath -Values $envValues
}
Write-Host "Deployed DCASRegistry to $contractAddress."
Write-Host "Updated blockchain settings in $envPath. IPFS pinning is $(if ($ipfsEnabled) { 'enabled' } else { 'disabled' })."

if (-not [bool]$config.launch_host_after_setup) {
    Write-Host "Host launch skipped. Start $hostLauncher to load the new settings."
    return
}

if (-not $PSCmdlet.ShouldProcess($hostLauncher, "Launch DCAS host")) {
    Write-Host "Host launch was not approved. Start $hostLauncher to load the new settings."
    return
}
Start-Process -FilePath $env:ComSpec `
    -ArgumentList @("/c", "`"$hostLauncher`"") `
    -WorkingDirectory $ProjectRoot

$statusDeadline = (Get-Date).AddSeconds(120)
$localServerUrl = "http://127.0.0.1:$hostPort"
$statusUrl = "$localServerUrl/api/blockchain/status"
$registryStatus = $null
while ((Get-Date) -lt $statusDeadline) {
    try {
        $registryStatus = Invoke-RestMethod -Uri $statusUrl -TimeoutSec 3
        if ($registryStatus.enabled) {
            break
        }
    } catch {
        # The host may still be starting.
    }
    Start-Sleep -Seconds 1
}
if (-not $registryStatus -or -not $registryStatus.enabled) {
    throw "The host did not report an enabled blockchain registry at $statusUrl within 120 seconds."
}
if ([long]$registryStatus.chain_id -ne [long]$config.chain_id -or
    [string]$registryStatus.contract_address -ne $contractAddress) {
    throw "The host is running, but its registry status does not match the deployed contract. Stop it and restart with the updated .env."
}

Write-Host "Registry verified: enabled on chain $($registryStatus.chain_id) at $($registryStatus.contract_address)."
Write-Host "Use the tunnel URL printed by the host window to connect DCAS.exe or a browser."
