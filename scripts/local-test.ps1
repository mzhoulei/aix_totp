<#
  本地一键联调：生成密钥 -> 构建 -> 启动 MySQL 版服务 -> 模拟开通回调 -> 生成签名入口页面。
  用法：.\scripts\local-test.ps1 -DbPassword '你的MySQL密码'
#>
param(
  [string]$DbPassword = '',
  [int]$Port = 18080,
  [string]$DbUrl = '',
  [string]$DbUser = 'aix_totp',
  [switch]$Rebuild,
  [switch]$NoBrowser,
  [switch]$Stop
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$local = Join-Path $root 'local'
$pidFile = Join-Path $local 'server.pid'
$keyFile = Join-Path $local 'test-keys.env'
$jar = Join-Path $root 'target\aix-totp-1.2.0.jar'

if (-not (Test-Path $local)) { New-Item -ItemType Directory -Path $local | Out-Null }

if ($Stop) {
  if (Test-Path $pidFile) {
    $oldPid = [int](Get-Content $pidFile -Raw).Trim()
    $process = Get-Process -Id $oldPid -ErrorAction SilentlyContinue
    if ($process) { Stop-Process -Id $oldPid -Force; Write-Host "已停止服务 PID=$oldPid" }
    Remove-Item $pidFile -ErrorAction SilentlyContinue
  } else {
    Write-Host '没有找到 server.pid，服务可能未由本脚本启动。'
  }
  return
}

function Resolve-Maven {
  $command = Get-Command mvn -ErrorAction SilentlyContinue
  if ($command) { return $command.Source }
  if ($env:MAVEN_HOME) {
    $candidate = Join-Path $env:MAVEN_HOME 'bin\mvn.cmd'
    if (Test-Path $candidate) { return $candidate }
  }
  throw '未找到 Maven。请安装 Maven 3.9+ 并加入 PATH，或设置 MAVEN_HOME。'
}

function New-Base64Key {
  $random = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  $bytes = [byte[]]::new(32)
  $random.GetBytes($bytes)
  $random.Dispose()
  return [Convert]::ToBase64String($bytes)
}

function Get-Hmac([string]$material, [byte[]]$keyBytes) {
  $hmac = [System.Security.Cryptography.HMACSHA256]::new($keyBytes)
  try {
    return [Convert]::ToBase64String($hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($material)))
  } finally { $hmac.Dispose() }
}

if (-not (Test-Path $keyFile)) {
  $signingKey = New-Base64Key
  $storageKey = New-Base64Key
  Set-Content -Path $keyFile -Encoding UTF8 -Value @(
    "AIXLONG_SIGNING_KEY=$signingKey",
    "TOTP_STORAGE_KEY=$storageKey",
    'AIXLONG_APP_ID=aixlong-local'
  )
  Write-Host "已生成测试密钥并保存到 $keyFile（请勿提交到版本库）"
}

$signingKey = ''
$storageKey = ''
$appId = 'aixlong-local'
foreach ($line in Get-Content $keyFile) {
  if ($line -match '^AIXLONG_SIGNING_KEY=(.*)$') { $signingKey = $Matches[1].Trim() }
  if ($line -match '^TOTP_STORAGE_KEY=(.*)$') { $storageKey = $Matches[1].Trim() }
  if ($line -match '^AIXLONG_APP_ID=(.*)$') { $appId = $Matches[1].Trim() }
}
$keyBytes = [Convert]::FromBase64String($signingKey)

if ([string]::IsNullOrEmpty($DbPassword)) {
  $secure = Read-Host 'MySQL 密码' -AsSecureString
  $DbPassword = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
    [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
}
if ([string]::IsNullOrEmpty($DbUrl)) {
  $DbUrl = "jdbc:mysql://127.0.0.1:3306/aix_totp?createDatabaseIfNotExist=true&useUnicode=true&characterEncoding=utf8&serverTimezone=Asia/Shanghai"
}

$maven = Resolve-Maven
Push-Location $root
try {
  if ($Rebuild -or -not (Test-Path $jar)) {
    Write-Host '正在构建 jar...'
    & $maven -B -DskipTests package
    if ($LASTEXITCODE -ne 0) { throw '构建失败' }
  }
  & $maven -q dependency:build-classpath '-Dmdep.outputFile=local/classpath.txt'
  if ($LASTEXITCODE -ne 0) { throw '生成依赖 classpath 失败' }
} finally { Pop-Location }

if (Test-Path $pidFile) {
  $oldPid = [int](Get-Content $pidFile -Raw).Trim()
  $oldProcess = Get-Process -Id $oldPid -ErrorAction SilentlyContinue
  if ($oldProcess) { Stop-Process -Id $oldPid -Force }
}

$env:AIXLONG_SIGNING_KEY = $signingKey
$env:AIXLONG_SIGNING_KEY_FORMAT = 'base64'
$env:TOTP_STORAGE_KEY = $storageKey
$env:AIXLONG_APP_ID = $appId
$env:PUBLIC_ORIGIN = "http://127.0.0.1:$Port"
$env:PORT = "$Port"
$env:DB_URL = $DbUrl
$env:DB_USER = $DbUser
$env:DB_PASSWORD = $DbPassword
$env:LOCAL_ADMIN_ENABLED = 'true'
$env:LOCAL_ADMIN_PASSWORD = 'local-admin-pass'

$process = Start-Process -FilePath 'java' -ArgumentList @('-jar', $jar) -WorkingDirectory $root `
  -PassThru -WindowStyle Hidden
$process.Id | Set-Content $pidFile
Write-Host "服务已启动 PID=$($process.Id)，等待就绪..."

$base = "http://127.0.0.1:$Port"
$ready = $false
for ($i = 0; $i -lt 80; $i++) {
  try {
    $response = Invoke-WebRequest -Uri "$base/enter" -UseBasicParsing -TimeoutSec 2
    if ($response.StatusCode -eq 200) { $ready = $true; break }
  } catch { Start-Sleep -Milliseconds 500 }
}
if (-not $ready) { throw "服务未能在 40 秒内就绪，请检查数据库配置和日志（PID=$($process.Id)）" }
Write-Host '服务已就绪。'

$suffix = [guid]::NewGuid().ToString('N').Substring(0, 8)
$orderNo = "LOCAL-$suffix"
$instanceId = "LOCAL-I-$suffix"
$userNo = "local-user-$suffix"

$bodyObject = @{
  eventType = 'PROVISION_INSTANCE'
  orderId = "oid-$orderNo"
  orderNo = $orderNo
  userNo = $userNo
  user = @{ userNo = $userNo; nickname = '本地用户'; avatar = ''; mobile = '138****0000'; email = 'a***@example.com' }
  appId = $appId
  appName = '本地测试'
  instanceName = '本地测试实例'
  amount = '1.00'
  expireTime = '2031-01-01T00:00:00+08:00'
}
$body = $bodyObject | ConvertTo-Json -Depth 6 -Compress
$timestamp = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds().ToString()
$webhookNonce = [guid]::NewGuid().ToString('N')
$signature = Get-Hmac "$timestamp`n$webhookNonce`n$body" $keyBytes
$webhookResponse = Invoke-WebRequest -Uri "$base/webhook/aixlong" -Method Post `
  -Body ([Text.Encoding]::UTF8.GetBytes($body)) -ContentType 'application/json; charset=utf-8' `
  -Headers @{ 'X-Aixlong-Timestamp' = $timestamp; 'X-Aixlong-Nonce' = $webhookNonce; 'X-Aixlong-Signature' = $signature } `
  -UseBasicParsing
Write-Host "开通回调响应：$($webhookResponse.Content)"

$entryTimestamp = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds().ToString()
$entryNonce = [guid]::NewGuid().ToString('N')
$material = "$appId`n$instanceId`n$orderNo`n$userNo`napp`n$entryTimestamp`n$entryNonce"
$entrySignature = Get-Hmac $material $keyBytes
$entryUrl = "$base/enter?platformAppId=$([uri]::EscapeDataString($appId))" +
  "&platformInstanceId=$([uri]::EscapeDataString($instanceId))" +
  "&platformOrderNo=$([uri]::EscapeDataString($orderNo))" +
  "&platformUserNo=$([uri]::EscapeDataString($userNo))" +
  "&platformEntry=app&timestamp=$entryTimestamp&nonce=$entryNonce" +
  "&signature=$([uri]::EscapeDataString($entrySignature))"

$simFile = Join-Path $local 'aixlong-sim.html'
$html = @"
<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>本地测试环境已就绪</title>
<style>body{font-family:system-ui,sans-serif;max-width:760px;margin:60px auto;padding:0 20px;line-height:1.8}
a.button{display:inline-block;padding:12px 20px;background:#0ea5e9;color:#fff;border-radius:8px;text-decoration:none}
code{background:#f1f5f9;padding:2px 6px;border-radius:4px}</style></head><body>
<h1>本地测试环境已就绪</h1>
<p>开通订单：<code>$orderNo</code>　平台实例 ID：<code>$instanceId</code>　租户：<code>$userNo</code></p>
<p><a class="button" href="$entryUrl">从模拟平台签名入口进入系统</a></p>
<p>链接 5 分钟内有效。进入后可添加 TOTP 账号，测试密钥可用 <code>JBSWY3DPEHPK3PXP</code>。</p>
<p>本地管理员：<code>local-admin-pass</code>（密码写在脚本里，仅用于本机验证）。</p>
</body></html>
"@
Set-Content -Path $simFile -Value $html -Encoding UTF8
Write-Host "已生成模拟入口页面：$simFile"
Write-Host "签名入口：$entryUrl"

if (-not $NoBrowser) { Start-Process $entryUrl }
Write-Host "`n完整协议联调（保持服务运行）："
Write-Host '  java -cp (Get-Content local/classpath.txt -Raw) scripts/Smoke.java http://127.0.0.1:18080'
Write-Host "停止服务：.\scripts\local-test.ps1 -Stop"
