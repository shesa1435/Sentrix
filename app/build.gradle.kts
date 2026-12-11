import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.ksp)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.hilt.android)
}

val localProperties = Properties().apply {
    val file = rootProject.file("local.properties")
    if (file.isFile) {
        file.inputStream().use(::load)
    }
}

fun readOptionalSecretOrFlag(propertyKey: String, envKey: String): String {
    val gradleValue = providers.gradleProperty(propertyKey).orNull
    val localValue = localProperties.getProperty(propertyKey)
    val envValue = providers.environmentVariable(envKey).orNull
    return (gradleValue ?: localValue ?: envValue ?: "").trim()
}

fun String.escapeForBuildConfigString(): String =
    replace("\\", "\\\\").replace("\"", "\\\"")

val phishtankAppKey = readOptionalSecretOrFlag(
    propertyKey = "sentrix.phishtank.appKey",
    envKey = "PHISHTANK_APP_KEY"
)
val openPhishWrittenPermissionGranted = readOptionalSecretOrFlag(
    propertyKey = "sentrix.openphish.writtenPermissionGranted",
    envKey = "SENTRIX_OPENPHISH_WRITTEN_PERMISSION_GRANTED"
).equals("true", ignoreCase = true)
val googleSafeBrowsingApiKey = readOptionalSecretOrFlag(
    propertyKey = "sentrix.googleSafeBrowsing.apiKey",
    envKey = "GOOGLE_SAFE_BROWSING_API_KEY"
)

android {
    namespace = "com.sentrix.app"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        applicationId = "com.sentrix.app"
        minSdk = 31
        targetSdk = 37
        versionCode = 1
        versionName = "1.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        buildConfigField(
            "String",
            "PHISHTANK_APP_KEY",
            "\"${phishtankAppKey.escapeForBuildConfigString()}\""
        )
        buildConfigField(
            "boolean",
            "OPENPHISH_WRITTEN_PERMISSION_GRANTED",
            openPhishWrittenPermissionGranted.toString()
        )
        buildConfigField(
            "String",
            "GOOGLE_SAFE_BROWSING_API_KEY",
            "\"${googleSafeBrowsingApiKey.escapeForBuildConfigString()}\""
        )
    }

    buildTypes {
        release {
            optimization {
                enable = true
                packageScope = setOf("androidx.**", "kotlin.**", "kotlinx.**")
            }
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    sourceSets {
        getByName("androidTest").assets.directories.add("$projectDir/schemas")
    }
}

ksp {
    arg("room.schemaLocation", "${projectDir}/schemas")
}

dependencies {
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.navigation.compose)
    implementation(libs.androidx.hilt.navigation.compose)
    implementation(libs.androidx.room.runtime)
    implementation(libs.androidx.room.ktx)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.hilt.android)
    implementation(libs.androidx.work.runtime.ktx)
    implementation(libs.androidx.hilt.work)
    ksp(libs.androidx.room.compiler)
    ksp(libs.hilt.compiler)
    ksp(libs.androidx.hilt.compiler)

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(libs.androidx.work.testing)

    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.room.testing)
    androidTestImplementation(libs.androidx.work.testing)
    androidTestImplementation(libs.kotlinx.coroutines.test)

    debugImplementation(libs.androidx.compose.ui.test.manifest)
    debugImplementation(libs.androidx.compose.ui.tooling)
}
