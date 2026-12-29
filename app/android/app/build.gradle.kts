import java.io.File
import java.util.Properties
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
    id("dev.flutter.flutter-gradle-plugin")
}

val fwRequestedAbis: List<String> = (project.findProperty("target-platform") as String?)
    ?.split(',')
    ?.mapNotNull {
        when (it.trim()) {
            "android-arm64" -> "arm64-v8a"
            "android-x64" -> "x86_64"
            else -> null
        }
    }
    ?.distinct()
    ?.takeIf { it.isNotEmpty() }
    ?: listOf("arm64-v8a", "x86_64")

val fwKeystoreProperties = Properties().apply {
    val propsFile = rootProject.file("key.properties")
    if (propsFile.isFile) {
        propsFile.inputStream().use { load(it) }
    }
}

fun fwSigningProp(propName: String, envName: String): String? =
    System.getenv(envName)?.takeIf { it.isNotBlank() }
        ?: fwKeystoreProperties.getProperty(propName)?.takeIf { it.isNotBlank() }

val fwReleaseStorePath = fwSigningProp("storeFile", "FW_ANDROID_KEYSTORE_PATH")
val fwReleaseStoreFile = fwReleaseStorePath?.let { path ->
    val f = File(path)
    if (f.isAbsolute) f else rootProject.file(path)
}
val fwReleaseStorePassword = fwSigningProp("storePassword", "FW_ANDROID_KEYSTORE_PASSWORD")
val fwReleaseKeyAlias = fwSigningProp("keyAlias", "FW_ANDROID_KEY_ALIAS")
val fwReleaseKeyPassword = fwSigningProp("keyPassword", "FW_ANDROID_KEY_PASSWORD")
val fwHasReleaseSigning = fwReleaseStoreFile?.isFile == true &&
    fwReleaseStorePassword != null &&
    fwReleaseKeyAlias != null &&
    fwReleaseKeyPassword != null

val fwEnableR8 = (project.findProperty("fwEnableR8")?.toString() != "false") &&
    (System.getenv("FW_ENABLE_R8") != "0")

android {
    namespace = "com.freshwarden"
    compileSdk = 35
    ndkVersion = System.getenv("ANDROID_NDK_HOME")?.let { File(it).name } ?: flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        applicationId = "com.freshwarden"
        minSdk = 26
        targetSdk = 35
        versionCode = flutter.versionCode
        versionName = flutter.versionName

        ndk {
            abiFilters += fwRequestedAbis
        }

        externalNativeBuild {
            cmake {
                arguments += listOf(
                    "-DCMAKE_C_STANDARD=11",
                    "-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON",
                )
                abiFilters += fwRequestedAbis
            }
        }
    }

    externalNativeBuild {
        cmake {
            path = file("CMakeLists.txt")
            version = "3.22.1"
        }
    }

    packaging {
        jniLibs {
            // Keep uncompressed 16 KB-aligned native libraries for Android 15+ compliance.
            useLegacyPackaging = false
        }
    }

    if (fwHasReleaseSigning) {
        signingConfigs {
            create("release") {
                storeFile = fwReleaseStoreFile
                storePassword = fwReleaseStorePassword
                keyAlias = fwReleaseKeyAlias
                keyPassword = fwReleaseKeyPassword
            }
        }
    }

    buildTypes {
        release {
            // Keep rules in proguard-rules.pro protect JNI/Keystore/Autofill/CredentialProvider
            // entry points. Opt in with -PfwEnableR8=true or FW_ENABLE_R8=1 once validated with
            // Gradle + Android SDK in CI/device testing.
            isMinifyEnabled = fwEnableR8
            isShrinkResources = fwEnableR8
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            if (fwHasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }
}

flutter {
    source = "../.."
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

val cameraxVersion = "1.4.2"

dependencies {
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.camera:camera-camera2:$cameraxVersion")
    implementation("androidx.camera:camera-core:$cameraxVersion")
    implementation("androidx.camera:camera-lifecycle:$cameraxVersion")
    implementation("androidx.camera:camera-view:$cameraxVersion")
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.credentials:credentials:1.3.0")
    implementation("androidx.fragment:fragment-ktx:1.8.5")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("com.google.zxing:core:3.5.4")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
}

// Automatically compile and stage matching Debug/Release Rust libraries (`libfw_frb.so` and
// `libfw_ffi.a`) before CMake/JNI packaging during `flutter run` / `flutter build`.
fun fwAbiToRustTarget(abi: String): String = when (abi) {
    "arm64-v8a" -> "aarch64-linux-android"
    "x86_64" -> "x86_64-linux-android"
    else -> throw GradleException("Unsupported Android ABI: $abi")
}

fun fwResolveCargoExecutable(): String {
    val isWindows = System.getProperty("os.name").lowercase().contains("win")
    val binaryName = if (isWindows) "cargo.exe" else "cargo"
    val pathEnv = System.getenv("PATH").orEmpty()
    for (dir in pathEnv.split(File.pathSeparator)) {
        if (dir.isBlank()) continue
        val candidate = File(dir, binaryName)
        if (candidate.isFile && candidate.canExecute()) {
            return candidate.absolutePath
        }
    }
    val home = System.getProperty("user.home").orEmpty()
    val fallbacks = listOf(
        File(home, ".cargo/bin/$binaryName"),
        File(home, ".local/share/mise/shims/$binaryName"),
    )
    for (candidate in fallbacks) {
        if (candidate.isFile && candidate.canExecute()) {
            return candidate.absolutePath
        }
    }
    throw GradleException("cargo executable not found on PATH, ~/.cargo/bin, or ~/.local/share/mise/shims")
}

fun fwResolveNdkPrebuiltDir(ndkDir: File): File {
    val prebuiltRoot = File(ndkDir, "toolchains/llvm/prebuilt")
    val preferred = listOf("linux-x86_64", "darwin-arm64", "darwin-x86_64", "windows-x86_64")
    for (host in preferred) {
        val dir = File(prebuiltRoot, host)
        if (dir.isDirectory) return dir
    }
    return prebuiltRoot.listFiles()?.firstOrNull { it.isDirectory }
        ?: throw GradleException("NDK LLVM prebuilt directory not found under ${prebuiltRoot.absolutePath}")
}

fun fwRegisterRustBuildTask(variantName: String, isRelease: Boolean) {
    val taskName = "buildRustLibs$variantName"
    val repoRoot = rootProject.projectDir.parentFile.parentFile
    val manifestPath = File(repoRoot, "Cargo.toml")
    val targetRoot = System.getenv("CARGO_TARGET_DIR")?.takeIf { it.isNotBlank() }?.let(::File)
        ?: File(repoRoot, "target")
    val profileDir = if (isRelease) "release" else "debug"
    val jniLibsDir = file("src/main/jniLibs")
    val rustLibsDir = file("src/main/rust-libs")
    val abis = fwRequestedAbis

    tasks.register(taskName) {
        group = "build"
        description = "Builds and stages Rust libraries (fw-frb, fw-ffi) for Android $variantName."
        onlyIf {
            val skipProp = project.findProperty("fwSkipCargoBuild")?.toString()
            val skipEnv = System.getenv("FW_SKIP_CARGO_BUILD")
            skipProp != "true" && (skipEnv.isNullOrBlank() || skipEnv == "0")
        }
        doLast {
            val ndkDir = android.ndkDirectory
            if (!ndkDir.isDirectory) {
                throw GradleException("Android NDK directory not found: ${ndkDir.absolutePath}")
            }
            val prebuiltBin = File(fwResolveNdkPrebuiltDir(ndkDir), "bin")
            val isWindows = System.getProperty("os.name").lowercase().contains("win")
            val clangSuffix = if (isWindows) ".cmd" else ""
            val arName = if (isWindows) "llvm-ar.exe" else "llvm-ar"
            val cargoExe = fwResolveCargoExecutable()

            for (abi in abis) {
                val triple = fwAbiToRustTarget(abi)
                val upperTriple = triple.uppercase().replace('-', '_')
                val clangExe = File(prebuiltBin, "${triple}26-clang$clangSuffix")
                val arExe = File(prebuiltBin, arName)
                if (!clangExe.isFile) {
                    throw GradleException("NDK clang wrapper not found: ${clangExe.absolutePath}")
                }
                if (!arExe.isFile) {
                    throw GradleException("NDK llvm-ar not found: ${arExe.absolutePath}")
                }

                val cmd = mutableListOf(
                    cargoExe,
                    "build",
                    "--manifest-path",
                    manifestPath.absolutePath,
                    "--target",
                    triple,
                    "-p",
                    "fw-frb",
                    "-p",
                    "fw-ffi",
                )
                if (isRelease) {
                    cmd += "--release"
                }

                val pb = ProcessBuilder(cmd)
                    .directory(repoRoot)
                    .inheritIO()
                val env = pb.environment()
                env["CARGO_TARGET_${upperTriple}_LINKER"] = clangExe.absolutePath
                val existingFlags = env["CARGO_TARGET_${upperTriple}_RUSTFLAGS"].orEmpty().trim()
                val pageSizeFlag = "-C link-arg=-Wl,-z,max-page-size=16384"
                env["CARGO_TARGET_${upperTriple}_RUSTFLAGS"] =
                    if (existingFlags.contains(pageSizeFlag)) {
                        existingFlags
                    } else {
                        listOf(existingFlags, pageSizeFlag).filter { it.isNotEmpty() }.joinToString(" ")
                    }
                env["CC_${triple.replace('-', '_')}"] = clangExe.absolutePath
                env["AR_${triple.replace('-', '_')}"] = arExe.absolutePath
                env["CC_$triple"] = clangExe.absolutePath
                env["AR_$triple"] = arExe.absolutePath

                val exitCode = pb.start().waitFor()
                if (exitCode != 0) {
                    throw GradleException("cargo build failed for $triple ($profileDir) with exit code $exitCode")
                }

                val frbSrc = File(targetRoot, "$triple/$profileDir/libfw_frb.so")
                val ffiSrc = File(targetRoot, "$triple/$profileDir/libfw_ffi.a")
                if (!frbSrc.isFile) {
                    throw GradleException("Expected libfw_frb.so missing at ${frbSrc.absolutePath}")
                }
                if (!ffiSrc.isFile) {
                    throw GradleException("Expected libfw_ffi.a missing at ${ffiSrc.absolutePath}")
                }

                val frbDst = File(jniLibsDir, "$abi/libfw_frb.so")
                val ffiDst = File(rustLibsDir, "$abi/libfw_ffi.a")
                frbDst.parentFile.mkdirs()
                ffiDst.parentFile.mkdirs()
                frbSrc.copyTo(frbDst, overwrite = true)
                ffiSrc.copyTo(ffiDst, overwrite = true)
            }
        }
    }

    tasks.matching { task ->
        task.name == "pre${variantName}Build" ||
            task.name.startsWith("configureCMake$variantName") ||
            task.name == "merge${variantName}JniLibFolders"
    }.configureEach {
        dependsOn(taskName)
    }
}

fwRegisterRustBuildTask("Debug", isRelease = false)
fwRegisterRustBuildTask("Profile", isRelease = true)
fwRegisterRustBuildTask("Release", isRelease = true)
