<!-- repo-header:start -->
<img src="https://github.com/writerslogic.png?size=160" alt="c2pa-html logo" width="120" align="left">

<h1>c2pa-html</h1>

<p><strong>C2PA manifest embedding, referencing, and hard binding for HTML documents</strong></p>

<br clear="left">

[![CI](https://img.shields.io/github/actions/workflow/status/writerslogic/c2pa-html/ci.yml?style=flat-square&labelColor=20232a&branch=main&label=CI)](https://github.com/writerslogic/c2pa-html/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://img.shields.io/ossf-scorecard/github.com/writerslogic/c2pa-html?style=flat-square&labelColor=20232a&label=OpenSSF)](https://securityscorecards.dev/viewer/?uri=github.com/writerslogic/c2pa-html) [![OpenSSF Best Practices](https://www.bestpractices.dev/projects/14411/badge)](https://www.bestpractices.dev/projects/14411) [![License](https://img.shields.io/github/license/writerslogic/c2pa-html?style=flat-square&labelColor=20232a&color=007ec6&label=license)](https://github.com/writerslogic/c2pa-html/blob/main/LICENSE-APACHE) [![Code of Conduct](https://img.shields.io/badge/code%20of%20conduct-Contributor%20Covenant%202.1-6a4c93?style=flat-square&labelColor=20232a)](https://github.com/writerslogic/c2pa-html/blob/main/CODE_OF_CONDUCT.md) [![C2PA](https://img.shields.io/badge/standard-C2PA%20related-6a4c93?style=flat-square&labelColor=20232a)](https://c2pa.org/) [![GitHub Sponsors](https://img.shields.io/badge/GitHub%20Sponsors-Sponsor-EA4AAA?style=flat-square&labelColor=20232a)](https://github.com/sponsors/dcondrey) <a href="https://crates.io/crates/c2pa-html"><img src="https://img.shields.io/crates/v/c2pa-html.svg?style=flat-square&labelColor=20232a&color=007ec6" alt="crates.io"></a> <a href="https://docs.rs/c2pa-html"><img src="https://img.shields.io/docsrs/c2pa-html?style=flat-square&labelColor=20232a&color=007ec6" alt="docs.rs"></a>
[![C2PA 2.5 | Compliant](https://img.shields.io/badge/C2PA_2.5-Compliant-2ea44f?style=flat-square)](https://spec.c2pa.org/specifications/specifications/2.5/specs/C2PA_Specification.html)
<!-- repo-header:end -->

## Overview

Implements the **Embedding Manifests into HTML** section of the [C2PA Technical Specification 2.5](https://spec.c2pa.org/specifications/specifications/2.5/specs/C2PA_Specification.html#embedding_manifests_into_html): a C2PA Manifest Store carried inline as the Base64 content of a `<script type="application/c2pa">` element, or referenced externally by a `<link rel="c2pa-manifest">` element, both in the document `head`.

```html
<head>
    <script type="application/c2pa">...Base64 Manifest Store...</script>
</head>
```

```toml
[dependencies]
c2pa-html = "0.2"
```

The same crate is published for JavaScript/WebAssembly and Python, built from this source:

```bash
npm install c2pa-html   # wasm-bindgen build
pip install c2pa-html   # PyO3 abi3 wheel, CPython 3.9+
```

HTML has its own embedding clause, so the structured-text method explicitly does
not apply to it — that method covers `text/*` formats *"not already covered by a
format-specific embedding section"*.

This crate owns two things:

1. **The association** — discover, embed, reference, and remove the `script` or `link` element.
2. **The hard binding** — the exact `c2pa.hash.data` coverage for HTML, with compute and verify.

Signature verification, certificate trust, assertion validation, and resolution
of an external manifest URI are not reimplemented here.

> [!NOTE]
> Not certified or conformance-tested by the C2PA. It implements the embedding and hard binding as specified.

## What it does

| | |
|---|---|
| `document` | discover, embed, reference, and remove a manifest association |
| `hardbinding` | the exact `c2pa.hash.data` coverage, with compute and verify |

Signature verification, certificate trust, assertion validation, and resolution
of an external manifest URI are out of scope.

## Reference an external manifest

The specification prefers this form.

```rust
use c2pa_html::document;

let page = b"<html>\n<head>\n    <title>Example</title>\n</head>\n<body></body>\n</html>";
let out = document::embed_reference(page, "https://fabrikam.example/m.c2pa")?;

let manifest = document::extract(&out)?;
assert_eq!(manifest.href(), Some("https://fabrikam.example/m.c2pa"));
# Ok::<(), c2pa_html::Error>(())
```

## Carry the manifest inline

```rust
use c2pa_html::document;

let page = b"<html>\n<head>\n    <title>Example</title>\n</head>\n<body></body>\n</html>";
let out = document::embed(page, b"manifest-store-bytes")?;

assert_eq!(
    document::extract(&out)?.store(),
    Some(&b"manifest-store-bytes"[..])
);
// Removing the manifest restores the document byte for byte.
assert_eq!(document::remove(&out)?, page);
# Ok::<(), c2pa_html::Error>(())
```

## Bind the document

```rust
use c2pa_html::document;
use c2pa_html::hardbinding::{compute_data_hash, verify_data_hash, Algorithm, Sha2};

let page = b"<html>\n<head>\n    <title>Example</title>\n</head>\n<body></body>\n</html>";
let out = document::embed(page, b"manifest-store-bytes")?;

let binding = compute_data_hash(&out, Algorithm::Sha256, &Sha2)?;
assert!(verify_data_hash(&out, &binding, &Sha2).is_ok());
# Ok::<(), c2pa_html::Error>(())
```

## Binding coverage

- **Inline** — one exclusion range covering the entire `script` element,
  `<script` through `</script>` inclusive. The hash is over the document with
  that range removed.
- **External** — no exclusion range at all. The hash is over the entire
  document, `link` element included, so the manifest URI cannot be swapped
  without breaking the binding.

The hash is over the bytes of the document *as stored*, with no normalization.
Anything that re-serializes the HTML — a CMS, a CDN, a formatter that rewrites
quote styles or collapses whitespace — shifts byte offsets and invalidates the
binding. That is by design: re-serialization is a content modification. Embed
after the final serialization step, or use an external manifest.

### The inline hash can be computed before the manifest exists

Because the exclusion covers the *entire* script element, the covered bytes are
the document with the element cut out — and `embed` adds no bytes outside the
element, so that is the original document. Signing an inline HTML manifest needs
no placeholder-reserve-then-fill dance: **hash, sign, embed**.

```rust
use c2pa_html::hardbinding::inline_hash_before_embed;
```

An external manifest has no exclusion, so the `link` element is inside the hash
and the order reverses: insert the `link` first, then hash.

## Discovery

Scoped to the document `head`, byte-oriented, and tolerant of how HTML is
actually written:

- all three attribute quoting forms — `rel="x"`, `rel='x'`, `rel=x`
- ASCII case-insensitive tag names, attribute names, `type`, and `rel`
- `rel` as a space-separated token list, per HTML
- `link` matched on `rel` alone; `type="application/c2pa"` is optional
- comments, doctypes, and the contents of other `script` and `style` elements
  are never mistaken for markup
- an implied `head` (both tags omitted) is still searched

A document shall carry at most one association. Two `script` elements, two
`link` elements, or one of each in the `head` mean, per C2PA 2.5, that the
asset "shall be treated as if no manifests were located". The specification
defines no status code for this (the 2.4 code `manifest.html.multipleManifests`
was removed), so `Error::MultipleManifests` has `code() == None` and
`is_no_manifest_located() == true`. `document::locate_all` still lists every
matching element.

Finding nothing, and an element that matches but yields no Manifest Store, are
likewise `is_no_manifest_located()` with no status code.

## Bytes, not text

The specification directs a validator to treat the document "as a series of
bytes (vs. text)", so every entry point takes `&[u8]` and returns `Vec<u8>`. A
document in a legacy ASCII-compatible encoding scans correctly, and byte offsets
mean what the hard binding says they mean.

## Zero dependencies, no features

Discovery, embedding, Base64, SHA-2, and the binding algorithm are all in-crate.
There is nothing to enable and nothing to pull in — the dependency list is empty
in every configuration.

SHA-256/384/512 are implemented against FIPS 180-4 and tested against the NIST
vectors. A hash is the one primitive where writing it yourself is
uncontroversial: fully specified, no key, public input, no timing side channel,
and published vectors that pin every path.

What that gives up is speed — no SHA-NI, no NEON. Immaterial for an HTML
document; it would not be for a multi-gigabyte asset, which is why hashing goes
through the `Hasher` trait. A caller with that problem injects an accelerated
implementation and never touches the built-in one.

## Related Crates

Part of a family of single-purpose crates, one per C2PA embedding method. Each
is standalone and independently versioned.

| Crate | Description |
|---|---|
| [c2pa-structured-text](https://crates.io/crates/c2pa-structured-text) | Structured text: ASCII-armoured manifest in a comment or front matter |
| [c2pa-unstructured-text](https://crates.io/crates/c2pa-unstructured-text) | Unstructured text: invisible Unicode variation-selector run |
| [c2pa-http](https://crates.io/crates/c2pa-http) | HTTP: the `c2pa-manifest` `Link` header, with a Tower middleware |
| [c2pa-text-binding](https://crates.io/crates/c2pa-text-binding) | Soft binding and content fingerprinting for text assets |
| [c2pa-vtt](https://crates.io/crates/c2pa-vtt) | WebVTT caption and subtitle embedding |
| [c2pa-zip](https://crates.io/crates/c2pa-zip) | ZIP-based documents: EPUB, DOCX, ODT, OXPS |
| [c2pa-warc](https://crates.io/crates/c2pa-warc) | WARC web archive embedding (ISO 28500) |
| [c2pa-fonts](https://crates.io/crates/c2pa-fonts) | OpenType/TrueType (SFNT) font embedding |
| [c2pa-ml](https://crates.io/crates/c2pa-ml) | ML model containers: GGUF, SafeTensors, ONNX |
| [c2pa](https://crates.io/crates/c2pa) | Official C2PA SDK |

## Security

Found a vulnerability? Please report it privately — see [SECURITY.md](./SECURITY.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.

Built by [WritersLogic](https://writerslogic.com)
