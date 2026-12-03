// `build.gradle.kts`
//
// Single-module build for `sh.tamga:tamga-sdk`. Crypto is implemented
// natively in `crypto/` (JDK built-ins for everything except Ed25519 --
// BouncyCastle's lightweight API, scoped to exactly that one primitive,
// since the JDK's own built-in EdDSA support only landed in JDK 15 and this
// module's bytecode target stays at 11). See CLAUDE.md for the full
// architecture rationale, why bytecode target and build-toolchain versions
// differ, and why the version comes from a git tag instead of a hand-bumped
// property.

plugins {
    `java-library`
    checkstyle
    jacoco
    id("com.github.spotbugs") version "6.5.15"
    id("com.palantir.git-version") version "5.2.0"
    id("com.vanniktech.maven.publish") version "0.37.0"
    signing
}

group = "sh.tamga"

// No hand-bumped version property anywhere in this repo. `com.palantir.git-version`
// derives it from the nearest git tag (`git tag v0.2.0` + a build IS the entire
// "bump the version" operation) — see this repo's CLAUDE.md "Branch & Commit
// Convention" section. `gitVersion()` returns `"unspecified"` in a
// shallow/tag-less checkout (e.g. this scaffold, pre-v0.1),
// which is fine for local `./gradlew build` but must never be what gets published.
//
// `gitVersion()` mimics `git describe --tags`, which returns the tag string
// verbatim -- it does NOT strip a leading "v" on its own, and the plugin's own
// `prefix` parameter is for multi-character component prefixes (e.g.
// "my-product@"), not a bare "v" (confirmed against the plugin's own valid-prefix
// regex, which requires a letter/digit run followed by a separator -- "v" alone
// doesn't qualify). Maven/Gradle coordinates must be a plain "1.1.1", not "v1.1.1"
// -- found the hard way when v1.1.1 published to Maven Central as literally
// "v1.1.1", which no standard `sh.tamga:tamga-sdk:1.1.1` dependency declaration
// resolves. Strip the prefix explicitly instead of relying on the plugin to.
val gitVersion: groovy.lang.Closure<String> by extra
version = gitVersion().toString().removePrefix("v")

java {
    // Bytecode target stays at Java 11 so consuming applications aren't forced
    // onto a newer JVM than the SDK itself needs (this is also why Ed25519 goes
    // through BouncyCastle below instead of the JDK's own EdDSA support, which
    // only landed in JDK 15). The BUILD toolchain is pinned higher (Temurin 17)
    // on purpose — Checkstyle 13.x's Ant task requires a JDK 21+ *runtime* to
    // execute regardless of bytecode level it lints (verified locally), and
    // eventual Android/AGP tooling benefits from a newer build JDK too, without
    // raising the floor for consumers. Do not let these two drift into the same
    // value by "simplifying" — they are deliberately different.
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11

    toolchain {
        languageVersion.set(JavaLanguageVersion.of(17))
        vendor.set(JvmVendorSpec.ADOPTIUM) // Temurin
    }

    // Hardware-fingerprint readers for Windows and macOS call the OS through JNA, which is an
    // OPTIONAL dependency: a consumer that never calls the detector, or runs only on Linux, must
    // not inherit it. A Gradle feature variant is the one construct that publishes exactly that --
    // the POM gets <optional>true</optional> entries and the Gradle module metadata gets the
    // default `sh.tamga:tamga-sdk-jna` capability a consumer can ask for. A plain `compileOnly` would
    // publish nothing at all and leave the coordinates undocumented. `usingSourceSet(main)` puts
    // the feature's dependencies on main's compile classpath without a second source set.
    registerFeature("jna") {
        usingSourceSet(sourceSets["main"])
    }

    // Deliberately NOT calling withSourcesJar()/withJavadocJar() here: this repo applies
    // com.vanniktech.maven.publish's MAIN plugin (not the `.base` variant), which internally
    // calls configureBasedOnAppliedPlugins() and already wires up its own sources/javadoc jar
    // tasks (including a task it names `plainJavadocJar`) once it detects the java-library
    // plugin is applied. Calling withSourcesJar()/withJavadocJar() here too used to create a
    // second, competing task-creation path for the same artifacts -- Gradle's task-graph
    // validation correctly flagged this as an undeclared dependency between
    // generateMetadataFileForMavenPublication and plainJavadocJar (their execution order
    // wasn't guaranteed), which surfaced as a real publishToMavenCentral failure. Confirmed
    // against the plugin's own docs: the "equivalent manual Gradle setup" it documents for
    // JavaLibrary publications IS exactly withSourcesJar()/withJavadocJar() -- i.e. it's an
    // either/or with the plugin's auto-configuration, not additive.
}

// Explicit, not left to the platform default: the CI matrix includes
// windows-latest, whose default source-file charset is NOT UTF-8 (unlike
// macOS/Linux) -- without this, a .java file containing literal non-ASCII
// characters (e.g. CanonicalJsonTest's café/日本語 literals) would compile
// correctly on macOS/Linux but potentially misread on Windows.
tasks.withType<JavaCompile> {
    options.encoding = "UTF-8"
    // sourceCompatibility/targetCompatibility alone only constrain language level and bytecode
    // version -- they do NOT stop code from linking against an API introduced after Java 11.
    // Under the Temurin 17 toolchain a call to, say, a Java 12+ method compiles cleanly and then
    // throws NoSuchMethodError on a real JDK 11 consumer. `release` compiles against the Java 11
    // API signatures themselves, turning that runtime failure into a compile error. The CI matrix
    // is 17/21 with no JDK 11 leg, so nothing else would catch it.
    options.release.set(11)
}
tasks.withType<Javadoc> {
    options.encoding = "UTF-8"
    // javadoc stops reporting after 100 warnings by default, which would hide a new one in any
    // package; raise the cap so every warning is printed.
    (options as StandardJavadocDocletOptions).addStringOption("Xmaxwarns", "10000")
}

repositories {
    mavenCentral()
}

dependencies {
    // --- Crypto (crypto/) ---
    // JDK built-ins cover Ed25519's siblings (AES-256-GCM via javax.crypto,
    // ECDSA-P256/RSA via java.security, HKDF-SHA256 hand-rolled over
    // javax.crypto.Mac) -- BouncyCastle is scoped to exactly the one real gap:
    // the JDK's own EdDSA support requires JDK 15+, but this module's bytecode
    // target is 11. Used via its lightweight API (Ed25519Signer +
    // Ed25519PublicKeyParameters) only -- never registered as a JCA Provider,
    // keeping the dependency's actual surface area narrow and auditable.
    // "jdk18on" means "JDK 1.8 and onward" (BouncyCastle's own naming
    // convention for their current general-purpose artifact line) -- covers
    // this module's Java 11 target.
    api("org.bouncycastle:bcprov-jdk18on:1.87")

    // --- Transport ---
    // Hand-rolled HTTP transport on OkHttp. `implementation`, not `api`: no OkHttp type appears
    // in this SDK's public signatures except TamgaClient.Builder.httpClient(OkHttpClient), which
    // is an opt-in escape hatch, so leaking OkHttp onto every consumer's compile classpath would
    // constrain their own dependency graph for nothing. Callers who do use that overload already
    // depend on OkHttp themselves by definition.
    //
    // OkHttp rather than java.net.http.HttpClient: this SDK is documented as running on Android
    // (README "Known gaps"), and java.net.http does not exist on Android at any API level.
    implementation("com.squareup.okhttp3:okhttp:5.5.1")

    // --- JSON ---
    // `FAIL_ON_UNKNOWN_PROPERTIES = false` config (forward-compat with server
    // additions) lives in TamgaJsonMapper, shared by the checkout/proof
    // offline-decode path and (eventually) TamgaClient's response mapping.
    api("com.fasterxml.jackson.core:jackson-databind:2.22.4")
    // Optional<T> (de)serialization support for model fields that are
    // genuinely absent-vs-null on the wire (see ecc:java-coding-standards on
    // Optional usage — fields, not method params).
    api("com.fasterxml.jackson.datatype:jackson-datatype-jdk8:2.22.4")
    // Instant/OffsetDateTime (de)serialization -- jackson-databind alone does
    // not understand java.time types.
    api("com.fasterxml.jackson.datatype:jackson-datatype-jsr310:2.23.0")

    // --- Optional: Windows and macOS hardware-fingerprint readers (D13) ---
    // Loaded reflectively, so nothing here is needed at runtime unless the detector reaches a
    // Windows or macOS machine. Without these two jars the readers report `not-on-this-platform`
    // with a hint naming these coordinates. Pinned after the JAVA-0b recheck on 2026-12-02:
    // 5.19.1 is the latest release (2026-06-12), OSV lists no advisory for either artifact, and
    // jna is Apache-2.0 OR LGPL-2.1 (used under Apache-2.0) with jna-platform Apache-2.0.
    "jnaImplementation"("net.java.dev.jna:jna:5.19.1")
    "jnaImplementation"("net.java.dev.jna:jna-platform:5.19.1")

    // --- Test (test scope only) ---
    testImplementation("org.junit.jupiter:junit-jupiter:5.14.5")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
    testImplementation("org.assertj:assertj-core:3.27.7")
    testImplementation("org.mockito:mockito-core:5.25.0")
    testImplementation("org.mockito:mockito-junit-jupiter:5.25.0")
    // A real loopback HTTP server for transport/client tests, mirroring how tamga-go tests its
    // client against net/http/httptest rather than a mocked round-tripper: the request actually
    // goes over a socket, so header construction, URL escaping and retry behaviour are exercised
    // end to end instead of asserted against a stub.
    testImplementation("com.squareup.okhttp3:mockwebserver3-junit5:5.5.1")
}

// The cross-SDK conformance program: prints only `<fingerprint hex> <source label>`. Its own source
// set, so it is linted like the rest but never ends up in the published jar.
val example: SourceSet by sourceSets.creating {
    compileClasspath += sourceSets.main.get().output + sourceSets.main.get().compileClasspath
    runtimeClasspath += output + compileClasspath + sourceSets.main.get().runtimeClasspath
}

tasks.register<JavaExec>("fingerprintExample") {
    description = "Prints this machine's hardware fingerprint; pass --args=\"<account-uuid> ...\"."
    group = "application"
    classpath = example.runtimeClasspath
    mainClass.set("sh.tamga.sdk.example.DetectFingerprint")
}

// The hardware-fingerprint smoke test prints what each source produced on the machine that runs it
// (reasons and value/no-value only, never a value), which is what a CI leg on Windows or macOS has
// to show; the lines are few.
tasks.withType<Test>().configureEach {
    testLogging {
        showStandardStreams = true
    }
}

tasks.test {
    useJUnitPlatform()
    systemProperty("tamga.test.jna", "present")
    finalizedBy(tasks.jacocoTestReport)
}

// JAVA-10: the fingerprint suite runs a second time with JNA removed from the test runtime
// classpath, because "without JNA" is a configuration real consumers ship and the readers branch
// on it. The jar names are matched by prefix, so a JNA bump cannot silently stop the filter from
// removing them; the suite also asserts the property below against the classpath it actually
// got, so a filter that removed nothing fails instead of passing as a second copy of the first run.
val testWithoutJna by tasks.registering(Test::class) {
    description = "Runs the fingerprint tests with JNA absent from the runtime classpath."
    group = "verification"
    useJUnitPlatform()
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath.filter { !it.name.startsWith("jna") }
    systemProperty("tamga.test.jna", "absent")
    filter {
        includeTestsMatching("sh.tamga.sdk.fingerprint.*")
        // Builds a buffer out of JNA types, so it cannot even load without JNA; the run with JNA
        // (`test`) executes it. Every other fingerprint test, including the reader and vector
        // suites, runs in both configurations.
        excludeTestsMatching("sh.tamga.sdk.fingerprint.JnaWindowsApiLayoutTest")
    }
}

tasks.jacocoTestReport {
    dependsOn(tasks.test)
    reports {
        xml.required.set(true) // consumed by codecov/codecov-action@v4 in CI
        html.required.set(true)
    }
}

jacoco {
    // Matches the CI-enforced gate documented in this repo's CLAUDE.md "Testing"
    // section.
    toolVersion = "0.8.16"
}

tasks.jacocoTestCoverageVerification {
    dependsOn(tasks.jacocoTestReport)
    violationRules {
        rule {
            limit {
                minimum = "0.80".toBigDecimal()
            }
        }
    }
}

tasks.check {
    dependsOn(tasks.jacocoTestCoverageVerification)
    dependsOn(testWithoutJna)
    // The publish workflow builds the javadoc jar, and a javadoc ERROR (an unresolved {@link},
    // say) fails the release after the tag and GitHub release already exist. v1.5.0 shipped that
    // way: `check` passed and nothing ran javadoc until the publish step. Warnings are not gated;
    // only errors fail this task.
    dependsOn(tasks.javadoc)
}

checkstyle {
    // Pinned below Checkstyle's latest (13.x) on purpose: 13.x's Ant task is compiled for a
    // newer class-file version than our Temurin 17 build toolchain can run (verified locally --
    // 13.10.0 fails with "compiled by a more recent version of the Java Runtime, class file
    // version 65.0" under JDK 17, i.e. it requires JDK 21+ to RUN, independent of what bytecode
    // level it lints). 12.x is the newest line confirmed to run under JDK 17.
    toolVersion = "12.3.1"
    configFile = file("config/checkstyle/google_checks.xml")
    maxWarnings = 0
}

spotbugs {
    // Default effort/threshold (MAX/MEDIUM) — tighten only if false-positive
    // noise on the crypto-adjacent packages proves it's warranted.
    excludeFilter.set(file("config/spotbugs/exclude.xml"))
}

tasks.withType<com.github.spotbugs.snom.SpotBugsTask>().configureEach {
    reports.create("html") {
        required.set(true)
    }
    reports.create("xml") {
        required.set(true)
    }
}

// --- Publishing ---
// `publishToMavenCentral(...)` targets the Central Publisher Portal
// (central.sonatype.com) by default in vanniktech/gradle-maven-publish-plugin
// 0.31+ — the plugin dropped the legacy-OSSRH-vs-Portal `SonatypeHost` choice
// once the legacy OSSRH hosts were fully sunset. Do not reintroduce a
// `SonatypeHost` argument; it no longer exists on this plugin version. See
// CLAUDE.md "Branch & Commit Convention". Actual release-please -> publish
// wiring lives in .github/workflows/release.yml.
//
// `automaticRelease = true`: without this, the plugin's default
// (`automaticRelease = false`) uploads a deployment to the Portal that then
// sits waiting for a human to log in and click "Publish" -- confirmed the
// hard way on the real v1.0.1 release, which uploaded successfully
// ("Uploaded bundle to Central Portal as USER_MANAGED") but did not actually
// reach Maven Central until manually published from the Portal UI. Since the
// whole point of chaining `publish` off release-please's own outputs
// (release.yml) is a fully unattended release pipeline, every release after
// v1.0.1 should auto-publish once Sonatype's server-side validation passes,
// with no manual Portal step.
mavenPublishing {
    publishToMavenCentral(automaticRelease = true)
    signAllPublications()

    coordinates(group.toString(), "tamga-sdk", version.toString())

    pom {
        name.set("tamga-sdk")
        // Fleet-wide wording, identical across every official Tamga SDK -- keep it in sync with
        // README.md's one-line description rather than re-describing this SDK's internals here.
        //
        // No keyword/tag field is set because a Maven POM has none: unlike crates.io, npm or
        // NuGet, Maven Central has no keywords element, so the canonical SDK keyword set
        // (licensing, software-licensing, license-key, activation, entitlements) has nowhere to
        // live in this manifest. Do not invent a `properties` entry for it; nothing consumes one.
        description.set(
            "Official Java SDK for Tamga. Integrate license activation, offline " +
                "verification, and machine management into your Java applications."
        )
        url.set("https://github.com/tamga-sh/tamga-java")

        licenses {
            license {
                name.set("MIT License")
                url.set("https://opensource.org/licenses/MIT")
            }
        }
        developers {
            developer {
                id.set("tamga")
                name.set("Tamga")
                url.set("https://tamga.sh")
            }
        }
        scm {
            url.set("https://github.com/tamga-sh/tamga-java")
            connection.set("scm:git:git://github.com/tamga-sh/tamga-java.git")
            developerConnection.set("scm:git:ssh://git@github.com/tamga-sh/tamga-java.git")
        }
    }
}

// In-memory GPG signing (no on-disk keyring in CI): reads
// ORG_GRADLE_PROJECT_signingInMemoryKey / ...KeyPassword project properties,
// which release.yml maps from repo secrets of the same suffix.
signing {
    val signingInMemoryKey: String? by project
    val signingInMemoryKeyPassword: String? by project
    if (signingInMemoryKey != null) {
        useInMemoryPgpKeys(signingInMemoryKey, signingInMemoryKeyPassword)
    }
}
