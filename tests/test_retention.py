import unittest
from datetime import datetime, timedelta, timezone

from cleanup import graph, plan
from registry import IMAGE_TYPES, INDEX_TYPES


def sha(number):
    return f"sha256:{number:064x}"


class RetentionTest(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 12, tzinfo=timezone.utc)
        self.policy = {
            "retention_days": 30,
            "retention_min_builds": 1,
            "retention_untagged_days": 7,
        }

    def version(self, number, age, *tags):
        return {"id": number, "created": self.now - timedelta(days=age), "tags": set(tags)}

    def test_expires_historical_aliases_but_keeps_current_index_and_children(self):
        versions = {
            sha(1): self.version(1, 45, "2.11.9-build.12.1", "2", "latest"),
            sha(2): self.version(2, 100),
            sha(3): self.version(3, 100),
            sha(4): self.version(4, 90, "2.10.4-build.8.1", "2.10", "2.10.4"),
            sha(5): self.version(5, 90),
            sha(6): self.version(6, 120, "2.9.0-build.3.1", "keep-before-upgrade"),
            sha(7): self.version(7, 3),
            sha(8): self.version(8, 70, "3.0.0-build.9.1"),
            sha(9): self.version(9, 20, "2.11.8-build.10.1"),
        }
        manifests = dict.fromkeys(versions, frozenset())
        manifests[sha(1)] = {sha(2), sha(3)}
        manifests[sha(4)] = {sha(5)}
        self.assertEqual(plan(versions, manifests, {}, self.policy, self.now), [sha(4), sha(5)])

    def test_retains_attachment_and_subject_of_kept_platform(self):
        index_type = "application/vnd.oci.image.index.v1+json"
        image_type = "application/vnd.oci.image.manifest.v1+json"
        self.assertIn(index_type, INDEX_TYPES)
        self.assertIn(image_type, IMAGE_TYPES)
        documents = {
            sha(1): {"mediaType": index_type, "manifests": [
                {"digest": sha(2)},
                {"digest": sha(3), "annotations": {"vnd.docker.reference.digest": sha(2)}},
            ]},
            sha(2): {"mediaType": image_type},
            sha(3): {"mediaType": image_type},
            sha(4): {"mediaType": image_type, "subject": {"digest": sha(2)}},
        }

        class FixtureRegistry:
            def manifest(self, name):
                return name, documents[name]

        versions = {sha(1): self.version(1, 90, "keep-release"),
                    sha(4): self.version(4, 90)}
        children, attachments = graph(FixtureRegistry(), versions)
        self.assertEqual(children[sha(3)], {sha(2)})
        self.assertEqual(plan(versions, children, attachments, self.policy, self.now), [])

    def test_stops_on_unrecognized_manifest(self):
        class FixtureRegistry:
            def manifest(self, name):
                return name, {"mediaType": "application/example"}

        with self.assertRaisesRegex(ValueError, "Unsupported"):
            graph(FixtureRegistry(), {sha(1): self.version(1, 100)})


if __name__ == "__main__":
    unittest.main()
