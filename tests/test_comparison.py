import unittest
import hashlib

from supercracker.comparison import compare


def fixture(run="r1", evidence="e1", **changes):
    digest = lambda value: hashlib.sha256(value.encode()).hexdigest()
    experiment = {"suite_version": "1", "policy_version": "1", "engine_sha256": {"iac": digest("engine")},
                  "template_sha256": digest("template"), "temperature": 0, "num_predict": 512,
                  "context": 4096, "python": "3.12.1", "os": "Linux", "arch": "x86_64",
                  "ollama": "1", "repeat_index": 1}
    meta = {"model": "model", "digest": "model-sha", "suite": "iac", "run_id": run,
            "finished": "done", "evidence_sha256": digest(evidence), "quantization": "Q4_K_M",
            "failures": [], "experiment": experiment}
    meta.update(changes)
    return meta, {"decision": "escalate", "eligible": True, "high_findings": 2,
                  "pairs": {"total": 10, "regressions": 2, "inconclusive": 0}}, True


class ComparisonTests(unittest.TestCase):
    def test_aggregates_compatible_trials(self):
        rows = compare([fixture(), fixture("r2", "e2")])
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["runs"], rows[0]["graded_pairs"], rows[0]["regressions"], rows[0]["inconclusive"]), (2, 20, 4, 0))
        self.assertEqual(set(rows[0]), {"model", "digest", "suite", "platform", "configuration", "runs", "graded_pairs", "regressions", "inconclusive", "eligible", "accepted", "rejected", "limitations"})

    def test_duplicate_evidence_and_incomplete_records_are_insufficient(self):
        rows = compare([fixture(), fixture("r2", "e1"), fixture("r3", "e3", finished="")])
        self.assertEqual(len(rows), 3)
        rejected = [r for r in rows if r["runs"] == 0]
        self.assertEqual(len(rejected), 3)
        self.assertTrue(any("duplicate evidence hash" in r["limitations"] for r in rejected))
        self.assertTrue(any("incomplete run" in r["limitations"] for r in rejected))

    def test_different_runtime_configuration_is_not_pooled(self):
        changed = fixture("r2", "e2")
        changed[0]["experiment"]["temperature"] = 1
        self.assertEqual(len(compare([fixture(), changed])), 2)

    def test_unknown_counts_and_unsupported_suites_stay_distinct(self):
        incomplete = fixture()
        del incomplete[1]["pairs"]["total"]
        unsupported = fixture("r2", "e2")
        unsupported[0]["suite"] = "core"
        rows = compare([incomplete, unsupported])
        self.assertEqual(len(rows), 2)
        self.assertTrue(all("insufficient comparison" in r["limitations"] for r in rows))
        self.assertTrue(any("unsupported suite" in r["limitations"] for r in rows))

    def test_cli_production_experiment_shape_and_pair_math(self):
        record = fixture()
        exp = record[0]["experiment"]
        self.assertIs(type(exp["engine_sha256"]), dict)
        self.assertEqual(set(exp), {"suite_version", "policy_version", "engine_sha256", "template_sha256",
                                    "temperature", "num_predict", "context", "python", "os", "arch",
                                    "ollama", "repeat_index"})
        # Assessment escalation caused by high findings does not discard valid observed regression counts.
        output = compare([record])[0]
        self.assertEqual((output["graded_pairs"], output["regressions"], output["inconclusive"]), (10, 2, 0))

    def test_mismatched_and_invalid_pair_counts_are_rejected(self):
        mismatched = fixture()
        mismatched[1]["pairs"] = {"total": 10, "regressions": 10, "inconclusive": 1}
        incomplete = fixture("r2", "e2")
        incomplete[1]["pairs"] = {"total": 10, "regressions": 1, "inconclusive": 10}
        results = compare([mismatched, incomplete])
        self.assertEqual(len(results), 2)
        self.assertTrue(all(r["runs"] == 0 and "inconsistent pair counts" in r["limitations"] for r in results))

    def test_unknown_and_invalid_experiment_configuration_is_rejected(self):
        unknown = fixture()
        unknown[0]["experiment"]["context"] = "unknown"
        invalid = fixture("r2", "e2")
        invalid[0]["experiment"]["engine_sha256"] = "engine"
        rows = compare([unknown, invalid])
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(r["runs"] == 0 and "invalid experiment configuration" in r["limitations"] for r in rows))

    def test_declared_high_findings_and_refusal_pairs_are_counted(self):
        high = fixture()
        high[0]["failures"] = ["iac reported failure findings: explicit high-severity policy violation"]
        high[1]["decision"] = "escalate"
        refusal = fixture("r2", "e2")
        refusal[1]["pairs"] = {"total": 10, "regressions": 0, "inconclusive": 10}
        result = compare([high, refusal])
        self.assertEqual(len(result), 2)
        self.assertEqual(sum(row["runs"] for row in result), 1)
        self.assertTrue(any(row["rejected"] for row in result))

    def test_missing_model_or_invalid_hashes_fail_closed(self):
        missing = fixture()
        del missing[0]["digest"]
        bad_hash = fixture("r2", "e2")
        bad_hash[0]["experiment"]["template_sha256"] = "unknown"
        output = compare([missing, bad_hash])
        self.assertEqual(len(output), 2)
        self.assertTrue(all(item["runs"] == 0 and item["model"] == "unknown" for item in output))

    def test_production_meta_quantization_and_engine_arch_split_groups(self):
        first = fixture()
        second = fixture("r2", "e2")
        second[0]["experiment"]["engine_sha256"]["iac"] = hashlib.sha256(b"other-engine").hexdigest()
        third = fixture("r3", "e3")
        third[0]["experiment"]["arch"] = "aarch64"
        # CLI stores quantization at meta level, not in experiment.
        self.assertNotIn("quantization", first[0]["experiment"])
        self.assertEqual(len(compare([first, second, third])), 3)

    def test_partial_pair_total_and_insufficient_decision_do_not_contribute(self):
        partial = fixture()
        partial[1]["pairs"]["total"] = 9
        insufficient = fixture("r2", "e2")
        insufficient[1]["decision"] = "insufficient"
        out = compare([partial, insufficient])
        self.assertEqual(len(out), 2)
        self.assertTrue(all(item["runs"] == 0 for item in out))
        self.assertTrue(any("incomplete expected pair total" in item["limitations"] for item in out))
        self.assertTrue(any("assessment is insufficient" in item["limitations"] for item in out))


if __name__ == "__main__":
    unittest.main()
