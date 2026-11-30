<#
  修复本地库 Flyway 迁移校验和：适用于 “Migration checksum mismatch for migration version 1”。
  只更新 flyway_schema_history，不改业务表结构。执行前请确认该库只包含本系统表。
  用法：.\scripts\flyway-repair.ps1
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$local = Join-Path $root 'local'
$classpathFile = Join-Path $local 'classpath.txt'

if (-not (Test-Path $local)) { New-Item -ItemType Directory -Path $local | Out-Null }

if (-not $env:DB_URL) { $env:DB_URL = Read-Host 'DB_URL（例如 jdbc:mysql://127.0.0.1:3306/aix_totp）' }
if (-not $env:DB_USER) { $env:DB_USER = Read-Host 'DB_USER' }
if (-not $env:DB_PASSWORD) {
  $secure = Read-Host 'DB_PASSWORD' -AsSecureString
  $env:DB_PASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
    [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
}

Push-Location $root
try {
  if (-not (Test-Path $classpathFile)) {
    $maven = $null
    $command = Get-Command mvn -ErrorAction SilentlyContinue
    if ($command) { $maven = $command.Source }
    if (-not $maven -and $env:MAVEN_HOME) {
      $candidate = Join-Path $env:MAVEN_HOME 'bin\mvn.cmd'
      if (Test-Path $candidate) { $maven = $candidate }
    }
    if (-not $maven) { throw '未找到 Maven，且 local/classpath.txt 不存在。请安装 Maven 3.9+ 并加入 PATH。' }
    & $maven -q dependency:build-classpath "-Dmdep.outputFile=local/classpath.txt"
    if ($LASTEXITCODE -ne 0) { throw '生成依赖 classpath 失败' }
  }
} finally { Pop-Location }

java '-Dfile.encoding=UTF-8' -cp (Get-Content $classpathFile -Raw) scripts/FlywayRepair.java
if ($LASTEXITCODE -ne 0) { throw "Flyway repair 失败，退出码 $LASTEXITCODE" }
