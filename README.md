# Crypto

A desktop application that shows how text is compressed, encrypted and hashed with the algorithms of the JDK, with
Java 27 and JavaFX 27.

![The main window of Crypto](docs/screenshot.png)

The ciphers, key derivations and hash algorithms are those the running JDK offers. It is a demonstration, not a tool to
protect data: passwords are visible.

## Requirements

JDK 27 as `JAVA_HOME` (Maven runs on it) and as a toolchain in `~/.m2/toolchains.xml` (compiling, tests, running and
packaging use it).

## Build and run

| Command | Result |
|---|---|
| `./mvnw verify` | Compiles (warnings are errors), checks the code style with Checkstyle, runs the tests, checks the Javadoc for completeness |
| `./mvnw compile exec:exec` | Starts the application |
| `./mvnw -Ppackage package` | Runtime image (`target/image`), application folder (`target/dist/Crypto`) and its ZIP |

## Releases

A release is a commit whose POM carries the version without `-SNAPSHOT`, with a tag `vX.Y.Z` on it. The example
releases `1.0.0` from an up-to-date `main` without local changes; `app.version` in `pom.xml` must already be `1.0.0`.
The quotes are needed in PowerShell.

```
./mvnw versions:set "-DnewVersion=1.0.0" "-DgenerateBackupPoms=false"
./mvnw verify
git commit -am "Release 1.0.0"
git tag v1.0.0
./mvnw versions:set "-DnewVersion=1.0.1-SNAPSHOT" "-DgenerateBackupPoms=false"
./mvnw versions:set-property "-Dproperty=app.version" "-DnewVersion=1.0.1" "-DgenerateBackupPoms=false"
./mvnw verify
git commit -am "Start development of 1.0.1"
git push origin main v1.0.0
```

The tag starts the workflow `release.yml`. It builds and tests the application and publishes a GitHub release with a ZIP
each for Windows and Linux (x64). The ZIPs contain their own Java runtime and are not signed. If the workflow fails
because of the code, fix it and release the next version instead of moving the tag.

## License

[MIT License](LICENSE)
