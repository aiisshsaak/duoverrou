# Downloads the pinned, official Syncthing release that DuoVerrou bundles and
# verifies it against hashes recorded here. Run once before `npx tauri build`
# or `npx tauri dev`. The binary is not committed to git.
#
# To update Syncthing: download the new release's sha256sum.txt.asc, verify it
# with Syncthing's release key (https://syncthing.net/release-key.txt,
# fingerprint FBA2 E162 F2F4 4657 B38F 0309 E566 5F9B D597 0C47), then update
# the three values below, EXE_SHA256 in apps/desktop/src-tauri/src/p2p.rs and
# docs/DEPENDENCY_INVENTORY.md.
$ErrorActionPreference = "Stop"
$Version   = "v2.1.7"
$ZipSha256 = "3ce7da770f546a8d02b65b2e7ee31f2a3b8b7c3f990ede045590cca4172ecfe1"
$ExeSha256 = "cd9aea20afda2b9bdba5aff2e6ac964ed5c2e741ed4ceb48ad9e1be096ca7891"

$Name = "syncthing-windows-amd64-$Version"
$Url  = "https://github.com/syncthing/syncthing/releases/download/$Version/$Name.zip"
$Bin  = Join-Path $PSScriptRoot "..\apps\desktop\src-tauri\binaries"
$Exe  = Join-Path $Bin "syncthing-x86_64-pc-windows-msvc.exe"

New-Item -ItemType Directory -Force $Bin | Out-Null
if ((Test-Path $Exe) -and ((Get-FileHash $Exe -Algorithm SHA256).Hash -eq $ExeSha256)) {
    Write-Host "Syncthing $Version already present and verified."
    exit 0
}

$Tmp = Join-Path ([IO.Path]::GetTempPath()) ("dv-syncthing-" + [Guid]::NewGuid())
New-Item -ItemType Directory $Tmp | Out-Null
try {
    $Zip = Join-Path $Tmp "$Name.zip"
    Write-Host "Downloading $Url"
    Invoke-WebRequest -Uri $Url -OutFile $Zip -UseBasicParsing
    if ((Get-FileHash $Zip -Algorithm SHA256).Hash -ne $ZipSha256) { throw "Syncthing archive hash mismatch: refusing to use it." }
    Expand-Archive -Path $Zip -DestinationPath $Tmp
    $Src = Join-Path $Tmp "$Name\syncthing.exe"
    if ((Get-FileHash $Src -Algorithm SHA256).Hash -ne $ExeSha256) { throw "syncthing.exe hash mismatch: refusing to use it." }
    Copy-Item $Src $Exe -Force
    Copy-Item (Join-Path $Tmp "$Name\LICENSE.txt") (Join-Path $Bin "syncthing-LICENSE.txt") -Force
    Copy-Item (Join-Path $Tmp "$Name\AUTHORS.txt") (Join-Path $Bin "syncthing-AUTHORS.txt") -Force
    Write-Host "Syncthing $Version verified and placed in $Bin"
} finally {
    Remove-Item -Recurse -Force $Tmp
}
