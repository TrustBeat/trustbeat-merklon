# Releasing the merklon connector to Maven Central

Coordinates: **`eu.trustbeat:trustbeat-merklon`**.

The `pom.xml` ships a `release` profile that builds the `-sources.jar` and
`-javadoc.jar`, GPG-signs every artifact, and uploads the bundle to the
[Maven Central Portal](https://central.sonatype.com). It is **inactive by
default**, so day-to-day `mvn test` / `mvn package` stay fast and need no key.
This mirrors `sdk/java` exactly.

## One-time setup — already done

The connector reuses the **same** `eu.trustbeat` namespace, GPG signing key, and
Central Portal token that publish `trustbeat-sdk` and the `merklon-*` artifacts.
If you have released any of those, there is **nothing new to set up** — the
verified namespace, published GPG public key, and `~/.m2/settings.xml`
`<server id="central">` entry already cover this artifact.

If you have not: follow `sdk/java/RELEASING.md` → "One-time setup" once (verify
namespace via DNS TXT, create + publish GPG key, generate a Portal user token).

## Prerequisite for this artifact: the public source repo

`pom.xml` `<scm>` points at **`github.com/TrustBeat/trustbeat-merklon`**, which
does not exist yet. Central does not verify SCM reachability, so the publish
succeeds without it — but the "source" link on the Central listing will 404
until you create that public mirror. Two options:

1. **Create the mirror** `TrustBeat/trustbeat-merklon` (public, MIT) and push the
   `connector/merklon-java` subtree to it — consistent with the per-SDK mirrors.
   To automate, add to `.github/workflows/mirror-sdks.yml`: the trigger
   `paths:` list gains `connector/**`, and the matrix gains
   `{ dir: connector/merklon-java, repo: trustbeat-merklon }`. (Do this only
   after the repo exists and the mirror GitHub App is installed on it, or the
   mirror job goes red.)
2. **Or** repoint `<scm>` at whatever public home you prefer before releasing.

## Cutting a release (local)

Version in `pom.xml` is already `0.1.0` (no `-SNAPSHOT` — the Portal rejects
snapshots).

```bash
cd connector/merklon-java
MAVEN_GPG_PASSPHRASE='<your-gpg-passphrase>' \
  mvn -P release clean deploy
```

What happens:

1. `clean test` — the 20 unit tests run (offline).
2. `package` — the library jar, the shaded **`-agent.jar`** (runnable
   `java -jar`), `-sources.jar`, and `-javadoc.jar`.
3. `verify` — `maven-gpg-plugin` signs every artifact (`.asc`).
4. `deploy` — `central-publishing-maven-plugin` uploads the bundle and, with
   `autoPublish=true` + `waitUntil=published`, releases it. Blocks until Central
   reports the version published (a few minutes).

> **Note — the agent uber-jar is published too.** The shaded `-agent.jar`
> (classifier `agent`, ~7 MB, bundles merklon-core + Scala stdlib + the SDK) is
> an attached artifact, so it is signed and uploaded to Central alongside the
> thin library. Consumers who only want the library get the default (classifier-
> less) jar and its transitive deps as normal; `java -jar` users can pull the
> `agent` classifier. If you would rather keep the uber-jar off Central and ship
> it as a GitHub Release asset instead, exclude the `agent` classifier from the
> `central-publishing-maven-plugin` before releasing.

## Dependencies are already on Central

`trustbeat-merklon` depends on `merklon-java_3:0.1.0` and `trustbeat-sdk:0.3.0`,
both already published, so consumers resolve the whole graph transitively.

## Bumping the version

Edit `<version>` in `pom.xml` (Central rejects re-publishing an existing
version). Use `X.Y.Z` for releases; append `-SNAPSHOT` only for local iteration.
Keep the `<version>0.1.0</version>` snippet in `README.md` in sync.
