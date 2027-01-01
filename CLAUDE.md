# Crypto

Shows how text is compressed, encrypted and hashed with the algorithms of the JDK, with Java 27 and JavaFX 27.

## Build

- Maven Wrapper on JDK 27 (`JAVA_HOME`); compiling, tests, `exec:exec`, jlink and jpackage use the
  JDK 27 toolchain from `~/.m2/toolchains.xml`.
- `mvnw verify`: compiles with `-Xlint:all -Werror`, runs Checkstyle (also on test code), all tests, and javadoc with
  doclint on the main code (every public and protected element needs a complete doc comment).
- `mvnw compile exec:exec`: starts the application.
- `mvnw -Ppackage package`: runtime image `target/image`, application folder `target/dist` and a ZIP of it.
- Project-specific values go into the POM's "Project" properties. All plugin and library versions are pinned as
  properties; check for updates with `mvnw versions:display-plugin-updates versions:display-property-updates`.

## Rules

- Never start the application without asking first: it opens a window on the user's PC.
- Run `mvnw verify` before every commit and commit only if it passes. Then review the diff for leftovers (debug
  output, commented-out code, missing tests).
- Code, identifiers, Javadoc and all documentation are in English.
- Documentation describes the current state briefly: no history, no user manual, nothing the code already says.
- Doc comments are Markdown only (`///`, JEP 467); never write `/** */`.
- Local variables use `var` wherever the type stays exactly the same (not with `null`, lambdas, array initializers,
  numeric widening or boxing).
- `final` wherever possible: local and pattern variables, parameters and catch parameters that are not reassigned. Every instance
  field is accessed with `this.` (Checkstyle enforces both).
- `Main` in the root package only launches the application; the JavaFX application class is `<Name>App`.
- Settings are stored with `java.util.prefs` under the node `name/ulbricht/<artifactId>`; tests use the in-memory
  preferences factory.
- Text files follow `.editorconfig`.

## Project specifics

- Only algorithms of the JDK, no own implementations and no libraries. They are discovered, never listed in code:
  `CipherCatalog`, `KeyDerivation.algorithms()` and `TextHash.algorithms()` ask the security providers.
- Packages `cipher`, `hash`, `pipeline` and `settings` do not know JavaFX; keep it that way.
- MVVM: `MainViewModel` holds all state and needs no running JavaFX; tests give it executors that run at once.
  `MainViewController` only binds and shows.
- The pipeline runs on one background thread; of the inputs that arrive meanwhile only the last one is kept. The keys
  are cached in `Pipeline`, as making them is slow on purpose.
- Never store or log the text or a password.
- One color scheme only: no dark mode.
- Every text exists in English (`messages.properties`) and German (`messages_de.properties`).
- Tests need no display: JavaFX runs on its headless platform (`test.jvm.options`); keep it that way.
- Look at the UI without opening a window: `mvnw test -Dtest=MainViewTest` with `-Dscreenshot=target/screenshot.png`
  (English), `-Dscreenshot.german=target/german.png` (German, details, wrong password),
  `-Dscreenshot.hash=target/hash.png` (the hash) or `-Dscreenshot.about=target/about.png` (the About dialog). After a
  visible change, render `docs/screenshot.png` again.
- Never edit the PNG/ICO/ICNS icons by hand: change `tools/IconGenerator.java`, run `java tools/IconGenerator.java`
  and commit its output.
