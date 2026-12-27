param([switch]$SkipRust, [string]$Sdk = "$env:LOCALAPPDATA\Android\Sdk", [string]$NdkVersion = '27.3.13750724')
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$native = Join-Path $root 'native'
$main = Join-Path $root 'app\src\main'
$build = Join-Path $root '.build'
$dist = Join-Path $root 'dist'
$tools = Join-Path $Sdk 'build-tools\35.0.0'
$androidJar = Join-Path $Sdk 'platforms\android-35\android.jar'
$ndk = Join-Path $Sdk "ndk\$NdkVersion\toolchains\llvm\prebuilt\windows-x86_64\bin"
$javaBin = Join-Path $env:JAVA_HOME 'bin'
function Run([string]$File, [string[]]$Arguments) {
    & $File @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$File returned $LASTEXITCODE" }
}
New-Item -ItemType Directory -Force -Path $build,$dist,(Join-Path $build 'gen'),(Join-Path $build 'classes'),(Join-Path $build 'dex') | Out-Null
if (!$SkipRust) {
    $localCargo = Join-Path $root '.toolchain\cargo'
    if (Test-Path (Join-Path $localCargo 'bin\cargo.exe')) {
        $env:CARGO_HOME = $localCargo
        $env:RUSTUP_HOME = Join-Path $root '.toolchain\rustup'
        $cargo = Join-Path $localCargo 'bin\cargo.exe'
    } else { $cargo = (Get-Command cargo -ErrorAction Stop).Source }
    foreach ($target in 'aarch64-linux-android','x86_64-linux-android') {
        $key = $target.Replace('-','_').ToUpperInvariant()
        $clang = Join-Path $ndk "$($target)26-clang.cmd"
        [Environment]::SetEnvironmentVariable("CARGO_TARGET_${key}_LINKER", $clang)
        [Environment]::SetEnvironmentVariable("CC_$($target.Replace('-','_'))", $clang)
        [Environment]::SetEnvironmentVariable("AR_$($target.Replace('-','_'))", (Join-Path $ndk 'llvm-ar.exe'))
        [Environment]::SetEnvironmentVariable("CARGO_TARGET_${key}_RUSTFLAGS", '-C link-arg=-Wl,-z,max-page-size=16384')
        Run $cargo @('build','--release','--locked','--target',$target,'--manifest-path',(Join-Path $native 'Cargo.toml'))
    }
}
$compiled = Join-Path $build 'resources.zip'
$base = Join-Path $build 'base.apk'
Run (Join-Path $tools 'aapt2.exe') @('compile','--dir',(Join-Path $main 'res'),'-o',$compiled)
Run (Join-Path $tools 'aapt2.exe') @('link','-o',$base,'-I',$androidJar,'--manifest',(Join-Path $main 'AndroidManifest.xml'),'--java',(Join-Path $build 'gen'),$compiled)
$javaSources = @(Get-ChildItem (Join-Path $main 'java'),(Join-Path $build 'gen') -Filter '*.java' -File -Recurse | ForEach-Object FullName)
Run (Join-Path $javaBin 'javac.exe') (@('-encoding','UTF-8','-source','8','-target','8','-classpath',$androidJar,'-d',(Join-Path $build 'classes')) + $javaSources)
$classes = @(Get-ChildItem (Join-Path $build 'classes') -Filter '*.class' -File -Recurse | ForEach-Object FullName)
Run (Join-Path $tools 'd8.bat') (@('--release','--min-api','26','--lib',$androidJar,'--output',(Join-Path $build 'dex')) + $classes)
$unsigned = Join-Path $build 'unsigned.apk'
Copy-Item -LiteralPath $base -Destination $unsigned -Force
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::Open($unsigned,[IO.Compression.ZipArchiveMode]::Update)
try {
    [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,(Join-Path $build 'dex\classes.dex'),'classes.dex') | Out-Null
    foreach ($arch in @(@('aarch64-linux-android','arm64-v8a'),@('x86_64-linux-android','x86_64'))) {
        $library = Join-Path $native "target\$($arch[0])\release\libtelegram_android_fix.so"
        $stripped = Join-Path $build "$($arch[1]).so"
        Run (Join-Path $ndk 'llvm-strip.exe') @('--strip-unneeded','-o',$stripped,$library)
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,$stripped,"lib/$($arch[1])/libtelegram_android_fix.so") | Out-Null
    }
} finally { $zip.Dispose() }
$aligned = Join-Path $build 'aligned.apk'
Run (Join-Path $tools 'zipalign.exe') @('-f','-P','16','4',$unsigned,$aligned)
$key = Join-Path $build 'local-signing.jks'
if (!(Test-Path $key)) {
    Run (Join-Path $javaBin 'keytool.exe') @('-genkeypair','-keystore',$key,'-storepass','android','-keypass','android','-alias','telegramfix','-keyalg','RSA','-keysize','2048','-validity','10000','-dname','CN=Telegram Android Fix')
}
$apk = Join-Path $dist 'telegram-android-fix.apk'
Run (Join-Path $tools 'apksigner.bat') @('sign','--ks',$key,'--ks-key-alias','telegramfix','--ks-pass','pass:android','--key-pass','pass:android','--out',$apk,$aligned)
Run (Join-Path $tools 'apksigner.bat') @('verify','--verbose','--print-certs',$apk)
Get-FileHash -LiteralPath $apk -Algorithm SHA256
