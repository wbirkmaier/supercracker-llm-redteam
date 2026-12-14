# Offline release verification

The release workflow publishes exactly `source.tar.gz`, `dependency-sbom.json`, and `SHA256SUMS`. Run the standard-library checker offline:

```sh
./scripts/verify_release.py --directory ./release-assets
```

It requires the directory to contain exactly the three required assets, checks exact manifest entries and streamed SHA-256 digests, and validates basic SPDX JSON fields (`spdxVersion` and `packages`). The gzip tar is fully decompressed through gzip EOF into a bounded spooled temporary file before parsing, so the expanded-size limit includes tar metadata, padding, and headers. Inspection does not extract files: the archive must contain regular files under `source/`; safe `source/` and nested directory headers from `git archive` are accepted. Duplicate paths, traversal, links, and unsupported types fail. Limits are compressed size (64 MiB), decompressed size (256 MiB), and member count (100,000). The SPDX JSON limit is 16 MiB. Reading gzip to EOF checks its CRC and trailer; malformed, truncated, or over-budget input fails closed. These are conservative limits and may need deliberate revision if published artifacts outgrow them. The checker does not query GitHub or any live service and never prints asset contents. **Checksums detect accidental or inconsistent changes; they do not authenticate who produced the assets.** Structural SPDX validation does not establish SBOM completeness or truth.

The workflow creates GitHub build-provenance attestations for `source.tar.gz` and `SHA256SUMS`. For later authorized published artifacts, authenticate those subjects separately using GitHub CLI (with `gh` installed and authenticated):

```sh
gh attestation verify source.tar.gz --repo OWNER/REPOSITORY
gh attestation verify SHA256SUMS --repo OWNER/REPOSITORY
```

Use the intended repository coordinates and review verification output/policy before relying on the result. These commands are not run by the offline checker and do not authenticate `dependency-sbom.json` as a separate attested subject.
