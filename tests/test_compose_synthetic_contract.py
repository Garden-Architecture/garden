from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class ComposeSyntheticContractTests(unittest.TestCase):
    def test_container_demo_receives_provenance_without_docker_access(self):
        compose = (ROOT / 'deploy/compose.synthetic.yml').read_text()
        dockerfile = (ROOT / 'Dockerfile').read_text()
        self.assertIn('GARDEN_SOURCE_REVISION', compose)
        self.assertIn('GARDEN_SOURCE_MODIFIED', compose)
        self.assertIn('GARDEN_SYNTHETIC_VERIFICATION_SCOPE: container-demonstration', compose)
        self.assertNotIn('docker.sock', compose)
        self.assertNotIn('privileged:', compose)
        self.assertIn('ARG GARDEN_SOURCE_REVISION=', dockerfile)
        self.assertIn('ARG GARDEN_SOURCE_MODIFIED=', dockerfile)
        self.assertIn('ENV GARDEN_SOURCE_REVISION=${GARDEN_SOURCE_REVISION}', dockerfile)

    def test_ci_supplies_checkout_revision_to_exact_compose_command(self):
        workflow = (ROOT / '.github/workflows/verify.yml').read_text()
        self.assertIn('git rev-parse --verify HEAD', workflow)
        self.assertIn('GITHUB_SHA', workflow)
        self.assertIn('GARDEN_SOURCE_MODIFIED=false', workflow)
        self.assertIn('docker compose -f deploy/compose.synthetic.yml up --build --exit-code-from demonstration', workflow)

    def test_host_harness_retains_independent_recovery(self):
        harness = (ROOT / 'scripts/synthetic-garden.sh').read_text()
        verify = (ROOT / 'scripts/verify.sh').read_text()
        self.assertIn('GARDEN_SYNTHETIC_VERIFICATION_SCOPE=full', harness)
        self.assertIn('GARDEN_SYNTHETIC_RECOVERY_DSN=', harness)
        self.assertIn('GARDEN_SYNTHETIC_SOURCE_CONTAINER=', harness)
        self.assertIn('GARDEN_SYNTHETIC_RECOVERY_CONTAINER=', harness)
        self.assertIn('./scripts/synthetic-garden.sh', verify)


if __name__ == '__main__':
    unittest.main()
