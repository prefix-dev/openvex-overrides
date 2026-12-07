# openvex-overrides

Public [OpenVEX](https://github.com/openvex/spec) statements for conda-forge
packages that vulnerability scanners flag but that are **not affected** or
already **fixed**. For example:

- conda-forge applied or backported an upstream patch in a new build;
- the advisory's version range is wrong (the vulnerable code arrived later);
- the vulnerable component is not in this package (it ships in a sibling package).

[basilisk](https://github.com/prefix-dev/basilisk) syncs this repository. Each
statement removes a package version from the advisory's affected set, and
basilisk shows the status and its reason next to the match.

## Layout

One document per package and vulnerability:

```
conda-forge/<first character of package>/<package>/<VULNERABILITY-ID>.json
```

For example, `conda-forge/l/libevent/CVE-2026-63380.json`. The vulnerability ID
is the one the scanner reports (`CVE-…`, `GHSA-…`, `PYSEC-…`); list other IDs for
the same flaw in `vulnerability.aliases`.

## Document format

Documents are OpenVEX v0.2.0 with these extra rules, enforced by
[`schema/override.schema.json`](schema/override.schema.json) and
[`scripts/validate.py`](scripts/validate.py):

| Field | Rule |
| --- | --- |
| `@id` | `https://github.com/prefix-dev/openvex-overrides/blob/main/<path>` |
| `statements[].vulnerability.name` | The file name without `.json` |
| `statements[].products[].@id` | A canonical conda PURL ([CEP 49](https://conda.org/learn/ceps/cep-0049)) for this package on conda-forge |
| `statements[].status` | `not_affected` or `fixed` |
| `not_affected` | Needs a `justification` and an `impact_statement` explaining why |
| `fixed` | Needs `status_notes` saying what fixed it (patch, backport, build); no `justification` |

### Choosing products

Product PURLs have the form `pkg:conda/conda-forge/<package>[@<version>][?<qualifiers>]`:

| You want to say | Product |
| --- | --- |
| Every version | `pkg:conda/conda-forge/arrow-cpp` |
| One version | `pkg:conda/conda-forge/libevent@2.1.12` |
| A version range | `pkg:conda/conda-forge/libevent?vers=vers:conda/%3C2.2` (CEP 49 `vers`, conda version ordering) |
| Builds of a version from a build number on | `pkg:conda/conda-forge/openssl@3.5.10?build_number=1` |
| Only one platform | add `subdir=linux-64` |
| One exact build string | add `build=h1234567_5` |

`vers` and an exact version are mutually exclusive. Write the PURL in canonical
form: range operators are percent-encoded (`<` is `%3C`, `>` is `%3E`, `|` is
`%7C`, `=` is `%3D`). `uv run scripts/validate.py --fix` rewrites them for you.

**Build-number convention.** A `fixed` product with `build_number=N` covers
build number N **and every later build** of that version: conda-forge build
numbers only increase, and a backported patch stays in later builds. This is
this repository's convention; plain OpenVEX treats qualifiers as exact matches.

## Example

```json
{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://github.com/prefix-dev/openvex-overrides/blob/main/conda-forge/o/openssl/CVE-2024-0000.json",
  "author": "prefix.dev",
  "timestamp": "2026-12-07T00:00:00Z",
  "version": 1,
  "statements": [
    {
      "vulnerability": {
        "name": "CVE-2024-0000"
      },
      "products": [
        {
          "@id": "pkg:conda/conda-forge/openssl@3.5.10?build_number=1"
        }
      ],
      "status": "fixed",
      "status_notes": "conda-forge backported the upstream fix in build 1 of 3.5.10; link the feedstock pull request and the upstream commit here."
    }
  ]
}
```

See [CONTRIBUTING.md](CONTRIBUTING.md) to add one.

## Validation

```sh
uv run scripts/validate.py                       # schema, layout, canonical PURLs, formatting
uv run scripts/validate.py --check-conda-forge   # also checks packages and versions exist
uv run scripts/validate.py --fix                 # rewrite formatting and PURLs canonically
```

CI runs the full check on every pull request and push.
