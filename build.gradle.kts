import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
  `java-library`
  `java-test-fixtures`
  `maven-publish`
  alias(libs.plugins.kotlinJvm)
}

group = "tcj"
version = "0.1.0"

repositories {
  mavenCentral()
}

dependencies {
  // misk types appear in the public API (NetworkInterceptor.Factory, KAbstractModule), so consumers
  // need them on their compile classpath; the version they get is their own.
  api(libs.misk)
  api(libs.miskActions)
  api(libs.miskInject)
  implementation(libs.miskCore)
  implementation(libs.miskService)
  implementation(libs.moshi)

  // FakeLapi: an in-process CrowdSec local API for consumers' tests. JDK + Moshi only.
  testFixturesImplementation(libs.moshi)

  testImplementation(libs.miskTesting)
  testImplementation(platform(libs.junitBom))
  testImplementation(libs.junitApi)
  testRuntimeOnly(libs.junitEngine)
  testRuntimeOnly(libs.junitPlatformLauncher)
  testRuntimeOnly(libs.slf4jSimple)
  testImplementation(libs.assertj)
}

// Runs on the hermit JDK 21, but targets 17 like misk itself so any misk service can use it.
java {
  sourceCompatibility = JavaVersion.VERSION_17
  targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
  compilerOptions {
    jvmTarget.set(JvmTarget.JVM_17)
  }
}

tasks.withType<Test> {
  useJUnitPlatform()
}

publishing {
  publications {
    create<MavenPublication>("maven") {
      from(components["java"])
    }
  }
}
