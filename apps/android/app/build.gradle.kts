plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
}

// Push-Independent First (DESIGN.md §8.2):
// Only apply Google Services plugin if the self-hoster provides app/google-services.json.
// The app compiles, runs, and delivers live approvals over polling/WebSocket with zero Firebase setup.
if (file("google-services.json").exists()) {
    apply(plugin = "com.google.gms.google-services")
}

android {
    namespace = "io.postkey.android"
    compileSdk = 36
    ndkVersion = "30.0.16248370"

    defaultConfig {
        applicationId = "io.postkey.android"
        minSdk = 30
        targetSdk = 35
        versionCode = 1
        versionName = "0.2.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        // 16 KB page-size compliant 64-bit ABIs (Android 15+ requirement)
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }

        // Linker flag metadata for any native compilation invoked via NDK/Rust cargo-ndk
        buildConfigField("String", "RUST_LINKER_PAGE_SIZE_FLAG", "\"-Wl,-z,max-page-size=16384\"")
        buildConfigField("String", "PROTOCOL_VERSION", "\"postkey/v1\"")
    }

    buildTypes {
        debug {
            applicationIdSuffix = ".debug"
            isMinifyEnabled = false
            buildConfigField("Boolean", "ALLOW_LOCALHOST_WORKER", "true")
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            buildConfigField("Boolean", "ALLOW_LOCALHOST_WORKER", "false")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlin {
        compilerOptions {
            jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    // Include UniFFI-generated Kotlin bindings when present alongside hand-written sources
    sourceSets {
        getByName("main") {
            jniLibs.srcDirs("src/main/jniLibs")
            val generatedBindings = file("../../../crates/postkey-ffi/generated/kotlin")
            if (generatedBindings.exists()) {
                java.srcDir(generatedBindings)
            }
        }
    }

    // 16 KB page-size compliance: store uncompressed, 16 KB aligned .so files directly in APK/AAB
    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

// Verification task ensuring every packaged .so in jniLibs has 16 KB (0x4000) LOAD segment alignment
tasks.register("verify16KbNativeAlignment") {
    group = "verification"
    description = "Verifies all native .so libraries in app/src/main/jniLibs have 16 KB ELF LOAD alignment"
    doLast {
        val jniDir = file("src/main/jniLibs")
        val soFiles = if (jniDir.exists()) {
            jniDir.walkTopDown().filter { it.isFile && it.extension == "so" }.toList()
        } else {
            emptyList()
        }
        if (soFiles.isEmpty()) {
            logger.lifecycle("No prebuilt .so files in src/main/jniLibs yet; packaging config verified (useLegacyPackaging=false, -Wl,-z,max-page-size=16384).")
            return@doLast
        }
        val sdkDir = android.sdkDirectory
        val ndkDir = File(sdkDir, "ndk/${android.ndkVersion}")
        val readelf = ndkDir.walkTopDown()
            .firstOrNull { it.isFile && it.name == "llvm-readelf" && it.canExecute() }
            ?: throw GradleException("llvm-readelf not found under $ndkDir")

        for (so in soFiles) {
            val proc = ProcessBuilder(readelf.absolutePath, "-lW", so.absolutePath)
                .redirectErrorStream(true)
                .start()
            val out = proc.inputStream.bufferedReader().readText()
            val exit = proc.waitFor()
            if (exit != 0) {
                throw GradleException("llvm-readelf failed for ${so.name}: $out")
            }
            val loadLines = out.lines().filter { it.trimStart().startsWith("LOAD") }
            if (loadLines.isEmpty()) {
                throw GradleException("${so.name} contains no LOAD segments")
            }
            for (line in loadLines) {
                val alignHex = line.trim().split(Regex("\\s+")).lastOrNull()
                    ?: throw GradleException("Cannot parse alignment in: $line")
                val align = alignHex.removePrefix("0x").toLongOrNull(16)
                    ?: throw GradleException("Invalid alignment value '$alignHex' in ${so.name}")
                if (align < 0x4000L || align % 0x4000L != 0L) {
                    throw GradleException("${so.name} LOAD segment alignment $alignHex is NOT 16 KB (0x4000) compliant! Rebuild with -Wl,-z,max-page-size=16384.")
                }
            }
            logger.lifecycle("Verified 16 KB LOAD alignment for ${so.relativeTo(projectDir)}")
        }
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.navigation.compose)

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons.extended)

    // Hardware BiometricPrompt + CryptoObject (override transitive fragment:1.1.0 for 32-bit ActivityResultRegistry requestCodes)
    implementation(libs.androidx.biometric)
    implementation(libs.androidx.fragment)

    // CameraX + pure-JVM ZXing for QR pairing scan & offline Receive QR generation
    implementation(libs.androidx.camera.core)
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)
    implementation(libs.zxing.core)

    // Networking (HTTPS + WebSocket) & Serialization
    implementation(libs.okhttp)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.coroutines.android)

    // UniFFI JNA runtime (5.17.0 ships 16 KB aligned libjnidispatch.so)
    implementation("${libs.jna.aar.get().module}:${libs.jna.aar.get().version}@aar")

    // Optional FCM high-priority generic alert receiver (push-independent inbox always works without it)
    implementation(libs.firebase.messaging)

    debugImplementation(libs.androidx.compose.ui.tooling)

    // JVM Unit Tests (JNA classes are inherited from implementation jna@aar)
    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)
}
