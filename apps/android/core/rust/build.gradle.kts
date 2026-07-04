import java.util.Properties

plugins {
    alias(libs.plugins.android.library)
}

android {
    namespace = "com.liaofl.twofa.core.rust"

    compileSdk {
        version = release(36) {
            minorApiLevel = 1
        }
    }

    defaultConfig {
        minSdk = 29
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlin {
        jvmToolchain(17)
    }

    sourceSets {
        getByName("main") {
            jniLibs.srcDir(layout.buildDirectory.dir("generated/rustJniLibs").get().asFile)
        }
    }
}

dependencies {
    implementation(project(":core:totp"))
    implementation(libs.jna)
}

val rustWorkspaceDir = rootProject.file("../../core/rust")
val rustJniLibsDir = layout.buildDirectory.dir("generated/rustJniLibs")
val rustHostLibraryName = when {
    System.getProperty("os.name").startsWith("Mac", ignoreCase = true) -> "libtwofa_core.dylib"
    System.getProperty("os.name").startsWith("Windows", ignoreCase = true) -> "twofa_core.dll"
    else -> "libtwofa_core.so"
}
val rustHostLibrary = rustWorkspaceDir.resolve("target/debug/$rustHostLibraryName")
val localProperties = Properties().apply {
    val file = rootProject.file("local.properties")
    if (file.exists()) {
        file.inputStream().use(::load)
    }
}
val androidSdkDir = localProperties.getProperty("sdk.dir")
    ?: System.getenv("ANDROID_HOME")
    ?: System.getenv("ANDROID_SDK_ROOT")
val androidNdkDir = androidSdkDir
    ?.let(::file)
    ?.resolve("ndk")
    ?.listFiles()
    ?.filter { it.isDirectory }
    ?.maxByOrNull { it.name }

val buildRustCoreHostNative by tasks.registering(Exec::class) {
    group = "rust"
    description = "Build twofa-core native library for JVM unit tests."
    workingDir = rustWorkspaceDir
    executable = "cargo"
    args("build", "-p", "twofa-core")
    inputs.file(rustWorkspaceDir.resolve("Cargo.toml"))
    inputs.file(rustWorkspaceDir.resolve("Cargo.lock"))
    inputs.dir(rustWorkspaceDir.resolve("crates/twofa-core/src"))
    outputs.file(rustHostLibrary)
}

val buildRustCoreAndroidNative by tasks.registering(Exec::class) {
    group = "rust"
    description = "Build twofa-core native libraries for Android ABIs."
    workingDir = rustWorkspaceDir
    executable = "cargo"
    args(
        "ndk",
        "-t",
        "arm64-v8a",
        "-t",
        "armeabi-v7a",
        "-t",
        "x86_64",
        "-o",
        rustJniLibsDir.get().asFile.absolutePath,
        "build",
        "-p",
        "twofa-core",
        "--release",
    )
    androidNdkDir?.let { ndkDir ->
        environment("ANDROID_NDK_HOME", ndkDir.absolutePath)
        environment("ANDROID_NDK_ROOT", ndkDir.absolutePath)
    }
    inputs.file(rustWorkspaceDir.resolve("Cargo.toml"))
    inputs.file(rustWorkspaceDir.resolve("Cargo.lock"))
    inputs.dir(rustWorkspaceDir.resolve("crates/twofa-core/src"))
    outputs.dir(rustJniLibsDir)
}

tasks.matching { it.name == "preBuild" }.configureEach {
    dependsOn(buildRustCoreAndroidNative)
}
