import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.shadow)
    alias(libs.plugins.spotless)
}

repositories {
    mavenCentral()
}

dependencies {
    // Burp supplies the Montoya API at runtime.
    compileOnly(libs.montoya.api)

    implementation(libs.flatlaf.core)
    implementation(libs.bundles.ikonli)
}

val burpJvm = JvmTarget.JVM_21

java {
    targetCompatibility = JavaVersion.toVersion(burpJvm.target)
}

kotlin {
    compilerOptions {
        jvmTarget = burpJvm
        freeCompilerArgs.add("-Xjdk-release=${burpJvm.target}")
    }
}

spotless {
    kotlin {
        ktlint(libs.versions.ktlint.get())
    }
    kotlinGradle {
        target("*.gradle.kts")
        ktlint(libs.versions.ktlint.get())
    }
}

tasks.shadowJar {
    // SystemInfo needs no native libraries. Burp manages the look and feel.
    exclude("com/formdev/flatlaf/natives/**")
    from(files("LICENSE", "NOTICE")) {
        into("META-INF")
    }
    // Ikonli discovers the bundled icon packs through Java's ServiceLoader.
    filesMatching(listOf("META-INF/services/**", "META-INF/*.kotlin_module")) {
        duplicatesStrategy = DuplicatesStrategy.INCLUDE
    }
    mergeServiceFiles()
}
