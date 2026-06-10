plugins {
    alias(libs.plugins.kotlin.jvm)
}

kotlin {
    jvmToolchain(17)
}

dependencies {
    testImplementation(libs.junit)
    testImplementation(libs.json)
}

tasks.withType<org.gradle.api.tasks.testing.Test>().configureEach {
    inputs.dir(rootProject.file("../../test-vectors"))
        .withPathSensitivity(org.gradle.api.tasks.PathSensitivity.RELATIVE)
}
