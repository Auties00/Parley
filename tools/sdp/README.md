# SDP harness sources

The SDP checks of the test suite (`src/test/java/com/github/auties00/parley/harness/sdp`) judge Parley's SDP by the
RFCs' own ABNF and by what real browsers write. This directory holds what produces their inputs.

## The grammar

`abnf-sources.tsv` lists the line ranges of the RFC text files (`https://www.rfc-editor.org/rfc/rfcNNNN.txt`) that hold
the ABNF of SDP and of the attributes Parley types; `abnf-errata.tsv` lists the verified errata that correct it.
`extract-abnf.py` copies them verbatim into `src/test/resources/com/github/auties00/parley/harness/sdp/abnf`:

```
python3 tools/sdp/extract-abnf.py <directory of rfcNNNN.txt> <errata.json>
```

`errata.json` is the RFC Editor's `https://www.rfc-editor.org/errata.json`. Each module records the SHA-256 of the RFC
text it came from. `SdpAbnfSourceTest` checks every rule, erratum and RFC example against those texts again when the
directory of RFC copies (with `errata.json`) is passed as `-Dparley.harness.sources=<dir>`; without it those cases are
skipped by name locally and fail in CI. The `test` and `scalar` jobs fetch the copies first
(`.github/scripts/fetch-rfc-sources.sh <dir>`), checking each RFC text against the SHA-256 its module records; the same
script fills a local directory:

```
bash .github/scripts/fetch-rfc-sources.sh target/rfc-sources
mvn test -Dparley.harness.sources=target/rfc-sources
```

## The browser captures

`src/test/resources/com/github/auties00/parley/harness/sdp/captured` holds session descriptions written by Chrome and
Firefox, with an `index.tsv` of the browser's user agent, the scenario and the SHA-256 of each file. Addresses of the
capturing machine are replaced by documentation addresses before a file is written (`it.SdpCaptures`), and a capture
that still holds one of the machine's addresses is refused.

To refresh them, with the browsers configured as the interop tests configure them (`parley.chrome`, `parley.firefox`
or `PARLEY_CHROME`, `PARLEY_FIREFOX`):

```
mvn test -Dtest=SdpCaptureTest -Dsurefire.failIfNoSpecifiedTests=false \
    -Dparley.sdpCaptures=src/test/resources/com/github/auties00/parley/harness/sdp/captured
```

Running a browser's interop suite (`-Pinterop`) with the same property adds the descriptions of every interop
scenario. In CI the interop job has Chrome for Testing and Firefox installed and can run the same command; the
captures are reviewed and committed by hand, never written by CI into the repository. Delete the directory first for a
clean set, since the index is appended to.
