# Comparison plan

The comparison helper aggregates only fully verified `assurance` and `iac`
records with complete runs, unique run IDs and evidence hashes, a model digest,
matching engine SHA-256, suite and policy versions, template hash, runtime
settings, and environment labels. The CLI currently records those settings in
`meta.json` under `experiment`: `suite_version`, `policy_version`,
`engine_sha256`, `template_sha256`, `temperature`, `num_predict`, `context`,
`os`, `arch`, `ollama`, and `repeat_index`. Trial index is not a configuration
dimension; other experiment settings are kept intact so unknown fields cannot
be mistaken for compatible observations.

Output consists of aggregate groups with model, digest, suite, platform,
configuration, runs, graded-pair count, regression count, inconclusive count,
and limitations. Counts summarize observed synthetic trials; they are not
probability estimates, nor do they establish malicious intent or attribution.
Unsupported suites and records with insufficient evidence remain explicitly
labelled as insufficient rather than being presented as valid comparisons.

Platform labels are bounded to recorded OS/architecture/runtime metadata. They
do not establish equal hardware, resource allocation, accelerator, or serving
conditions. No energy or latency evidence is currently available, so this plan
makes no performance or efficiency comparison. Such conclusions require
separately collected, validated measurements and documented hardware/runtime
controls.
