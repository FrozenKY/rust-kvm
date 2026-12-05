param(
    [string]$Device = "",
    [string]$OutDir = "",
    [string]$KeystorePass = $env:RUSTKVM_KEYSTORE_PASS,
    [switch]$InitKeystore,
    [switch]$Install,
    [switch]$Launch
)

$ErrorActionPreference = "Stop"

if ($Launch -and -not $Install) {
    throw "-Launch requires -Install."
}
if ([string]::IsNullOrWhiteSpace($KeystorePass)) {
    throw "Keystore password not provided. Pass -KeystorePass <pass> or set `$env:RUSTKVM_KEYSTORE_PASS."
}

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectRoot = Split-Path -Parent $Root
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $ProjectRoot "dist"
}
$RustDir = Join-Path $Root "rust-core"
$AppDir = Join-Path $Root "app"
$BuildDir = Join-Path $Root "build"

$SdkDir = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } elseif ($env:ANDROID_SDK_ROOT) { $env:ANDROID_SDK_ROOT } else { Join-Path $env:LOCALAPPDATA "Android\Sdk" }
$BuildTools = Join-Path $SdkDir "build-tools\35.0.0"
$AndroidJar = Join-Path $SdkDir "platforms\android-35\android.jar"
if ([string]::IsNullOrWhiteSpace($env:JAVA_HOME)) {
    throw "JAVA_HOME is not set. Point JAVA_HOME to a JDK 11+ installation."
}
$JavaBin = Join-Path $env:JAVA_HOME "bin"

$Aapt2 = Join-Path $BuildTools "aapt2.exe"
$D8 = Join-Path $BuildTools "d8.bat"
$ZipAlign = Join-Path $BuildTools "zipalign.exe"
$ApkSigner = Join-Path $BuildTools "apksigner.bat"
$Javac = Join-Path $JavaBin "javac.exe"
$Jar = Join-Path $JavaBin "jar.exe"
$Keytool = Join-Path $JavaBin "keytool.exe"

foreach ($reqPath in @($AndroidJar, $Aapt2, $D8, $ZipAlign, $ApkSigner, $Javac, $Jar, $Keytool)) {
    if (-not (Test-Path $reqPath)) {
        throw "Required Android/JDK build tool not found: $reqPath (check ANDROID_HOME / JAVA_HOME and install Android SDK Platform 35 + Build-Tools 35.0.0)."
    }
}
$Keystore = Join-Path $Root "rustkvm-release.keystore"
if (-not (Test-Path $Keystore) -and -not $InitKeystore) {
    throw "Release keystore not found: $Keystore. Provide your existing release keystore or pass -InitKeystore once to initialize a new local signing key."
}

Write-Host "[0/6] Building embedded ADB Phone Agent (src/assets/rustkvm-adb.jar)..." -ForegroundColor Cyan
$AdbSrc = Join-Path $Root "adb-agent\src\com\rustkvm\adb\AdbServer.java"
$AdbBuildDir = Join-Path $Root "build-adb"
$AdbClasses = Join-Path $AdbBuildDir "classes"
$AdbDex = Join-Path $AdbBuildDir "dex"
$AssetsDir = Join-Path $ProjectRoot "src\assets"
if (Test-Path $AdbBuildDir) { Remove-Item -Recurse -Force $AdbBuildDir }
New-Item -ItemType Directory -Force -Path $AdbClasses, $AdbDex, $AssetsDir | Out-Null
& $Javac --release 11 -encoding UTF-8 -classpath $AndroidJar -d $AdbClasses $AdbSrc
if ($LASTEXITCODE -ne 0) { throw "adb-agent javac failed" }
$AdbClassFiles = Get-ChildItem -Path $AdbClasses -Recurse -Filter "*.class" | ForEach-Object { $_.FullName }
& $D8 --min-api 29 --lib $AndroidJar --output $AdbDex $AdbClassFiles
if ($LASTEXITCODE -ne 0) { throw "adb-agent d8 failed" }
$AdbJarOut = Join-Path $AssetsDir "rustkvm-adb.jar"
& $Jar cf $AdbJarOut -C $AdbDex classes.dex
if ($LASTEXITCODE -ne 0) { throw "adb-agent jar failed" }
Write-Host ("  OK: " + $AdbJarOut + " (" + (Get-Item $AdbJarOut).Length + " bytes)")

Write-Host "[1/6] Building ARM64 Rust JNI Core (librust_kvm_android.so)..." -ForegroundColor Cyan
if (-not $env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER) {
    $Sysroot = (rustc --print sysroot).Trim()
    $HostTriple = ((rustc -vV | Select-String '^host:\s*(.+)$').Matches[0].Groups[1].Value).Trim()
    $BundledLld = Join-Path $Sysroot "lib\rustlib\$HostTriple\bin\rust-lld.exe"
    if (Test-Path $BundledLld) {
        $env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = $BundledLld
    }
}
Push-Location $RustDir
try {
    cargo test
    if ($LASTEXITCODE -ne 0) { throw "Rust core unit tests failed" }
    cargo build --release --target aarch64-linux-android
    if ($LASTEXITCODE -ne 0) { throw "Rust ARM64 build failed" }
} finally {
    Pop-Location
}
$SoPath = Join-Path $RustDir "target\aarch64-linux-android\release\librust_kvm_android.so"
if (-not (Test-Path $SoPath)) { throw "Missing $SoPath" }
Write-Host ("  OK: " + $SoPath + " (" + (Get-Item $SoPath).Length + " bytes)")

Write-Host "[2/6] Compiling Android resources with aapt2..." -ForegroundColor Cyan
if (Test-Path $BuildDir) { Remove-Item -Recurse -Force $BuildDir }
$ResCompiled = Join-Path $BuildDir "res_compiled"
$GenDir = Join-Path $BuildDir "gen"
$ClassesDir = Join-Path $BuildDir "classes"
$DexDir = Join-Path $BuildDir "dex"
New-Item -ItemType Directory -Force -Path $ResCompiled, $GenDir, $ClassesDir, $DexDir, $OutDir | Out-Null

& $Aapt2 compile --dir (Join-Path $AppDir "res") -o (Join-Path $ResCompiled "res.zip")
if ($LASTEXITCODE -ne 0) { throw "aapt2 compile failed" }

$BaseApk = Join-Path $BuildDir "base.apk"
& $Aapt2 link `
    -I $AndroidJar `
    --manifest (Join-Path $AppDir "AndroidManifest.xml") `
    --java $GenDir `
    --min-sdk-version 29 `
    --target-sdk-version 35 `
    -o $BaseApk `
    (Join-Path $ResCompiled "res.zip")
if ($LASTEXITCODE -ne 0) { throw "aapt2 link failed" }

Write-Host "[3/6] Compiling Java sources (JDK --release 11)..." -ForegroundColor Cyan
$JavaFiles = @()
$JavaFiles += (Get-ChildItem -Path (Join-Path $AppDir "src") -Recurse -Filter "*.java" | ForEach-Object { $_.FullName })
$JavaFiles += (Get-ChildItem -Path $GenDir -Recurse -Filter "*.java" | ForEach-Object { $_.FullName })

& $Javac --release 11 -encoding UTF-8 -classpath $AndroidJar -d $ClassesDir $JavaFiles
if ($LASTEXITCODE -ne 0) { throw "javac failed" }

Write-Host "[4/6] Converting bytecode to DEX with d8..." -ForegroundColor Cyan
$ClassFiles = Get-ChildItem -Path $ClassesDir -Recurse -Filter "*.class" | ForEach-Object { $_.FullName }
& $D8 --min-api 29 --lib $AndroidJar --output $DexDir $ClassFiles
if ($LASTEXITCODE -ne 0) { throw "d8 failed" }

Write-Host "[5/6] Packaging classes.dex + uncompressed STORED 16KB-aligned librust_kvm_android.so..." -ForegroundColor Cyan
$UnalignedApk = Join-Path $BuildDir "unaligned.apk"
Copy-Item -Force $BaseApk $UnalignedApk

$StageDir = Join-Path $BuildDir "stage"
$LibArm64 = Join-Path $StageDir "lib\arm64-v8a"
New-Item -ItemType Directory -Force -Path $LibArm64 | Out-Null
Copy-Item -Force (Join-Path $DexDir "classes.dex") (Join-Path $StageDir "classes.dex")
Copy-Item -Force $SoPath (Join-Path $LibArm64 "librust_kvm_android.so")

Push-Location $StageDir
try {
    # jar uf0 writes true ZIP STORED (method 0, uncompressed) required by Android 15/16 mmap loader
    & $Jar uf0 $UnalignedApk "classes.dex" "lib/arm64-v8a/librust_kvm_android.so"
    if ($LASTEXITCODE -ne 0) { throw "jar uf0 failed" }
} finally {
    Pop-Location
}

$AlignedApk = Join-Path $BuildDir "aligned.apk"
& $ZipAlign -P 16 -f 4 $UnalignedApk $AlignedApk
if ($LASTEXITCODE -ne 0) { throw "zipalign failed" }
& $ZipAlign -c -P 16 -v 4 $AlignedApk
if ($LASTEXITCODE -ne 0) { throw "zipalign -c verification failed" }

Write-Host "[6/6] Signing APK with v2/v3 keystore..." -ForegroundColor Cyan
$prevKsPassEnv = $env:RUSTKVM_KEYSTORE_PASS
$env:RUSTKVM_KEYSTORE_PASS = $KeystorePass
try {
    if (-not (Test-Path $Keystore)) {
        & $Keytool -genkeypair -v -keystore $Keystore -alias rustkvm -keyalg RSA -keysize 2048 -validity 10000 `
            -storepass:env RUSTKVM_KEYSTORE_PASS -keypass:env RUSTKVM_KEYSTORE_PASS `
            -dname "CN=RustKVM, OU=Mobile, O=RustKVM, C=US"
        if ($LASTEXITCODE -ne 0) { throw "keytool failed" }
    }

    $FinalApk = Join-Path $OutDir "RustKVM-mobile.apk"
    & $ApkSigner sign `
        --ks $Keystore `
        --ks-key-alias rustkvm `
        --ks-pass env:RUSTKVM_KEYSTORE_PASS `
        --key-pass env:RUSTKVM_KEYSTORE_PASS `
        --out $FinalApk `
        $AlignedApk
    if ($LASTEXITCODE -ne 0) { throw "apksigner sign failed" }

    & $ApkSigner verify --print-certs $FinalApk
    if ($LASTEXITCODE -ne 0) { throw "apksigner verify failed" }
} finally {
    if ($null -eq $prevKsPassEnv) {
        Remove-Item Env:RUSTKVM_KEYSTORE_PASS -ErrorAction SilentlyContinue
    } else {
        $env:RUSTKVM_KEYSTORE_PASS = $prevKsPassEnv
    }
}

$IdsigFile = "$FinalApk.idsig"
if (Test-Path $IdsigFile) {
    Remove-Item -Force $IdsigFile -ErrorAction SilentlyContinue
}

$sz = (Get-Item $FinalApk).Length
Write-Host ("APK READY: $FinalApk ($sz bytes)") -ForegroundColor Green

if ($Install) {
    $adbArgs = @()
    if ($Device -ne "") { $adbArgs += @("-s", $Device) }
    Write-Host ("Installing APK to device " + ($(if ($Device) { $Device } else { "default" })) + "...") -ForegroundColor Cyan
    & adb @adbArgs install -r -t $FinalApk
    if ($LASTEXITCODE -ne 0) { throw "adb install failed" }
    if ($Launch) {
        & adb @adbArgs shell am start -n com.rustkvm.mobile/.MainActivity
    }
}
