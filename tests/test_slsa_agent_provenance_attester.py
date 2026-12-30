import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from slsa_agent_provenance_attester import (
    AgentRunMaterial,
    ProvenanceError,
    ToolManifestEntry,
    create_attestation,
    verify_attestation,
)
from slsa_agent_provenance_attester.cli import main


class TestSlsaAgentProvenanceAttester(unittest.TestCase):
    def _sample_material(self) -> AgentRunMaterial:
        return AgentRunMaterial(
            model_id="gemini-2.5-flash",
            model_digest="sha256:" + "a" * 64,
            system_prompt="You are a careful code reviewer.",
            git_commit="abcdef1234567",
            tools=[
                ToolManifestEntry(name="read_file", version="1.0.0", sha256="b" * 64),
                ToolManifestEntry(name="list_dir", version="1.0.0", sha256="c" * 64),
            ],
            environment={"env": "prod"},
        )

    def test_create_and_verify_roundtrip(self):
        stmt = create_attestation(self._sample_material(), secret_key="top-secret", timestamp="2026-12-30T10:00:00Z")
        report = verify_attestation(stmt.to_dict(), secret_key="top-secret")
        self.assertTrue(report.valid)
        self.assertTrue(report.signature_valid)
        self.assertTrue(report.tools_digest_valid)
        self.assertEqual(report.issues, [])

    def test_tool_ordering_is_deterministic(self):
        m1 = self._sample_material()
        m2 = AgentRunMaterial(
            model_id=m1.model_id,
            model_digest=m1.model_digest,
            system_prompt=m1.system_prompt,
            git_commit=m1.git_commit,
            tools=list(reversed(m1.tools)),
            environment=m1.environment,
        )
        s1 = create_attestation(m1, secret_key="k", timestamp="2026-12-30T00:00:00Z")
        s2 = create_attestation(m2, secret_key="k", timestamp="2026-12-30T00:00:00Z")
        self.assertEqual(s1.tools_digest, s2.tools_digest)
        self.assertEqual(s1.hmac_signature, s2.hmac_signature)

    def test_tamper_detection_fails_verification(self):
        stmt = create_attestation(self._sample_material(), secret_key="secret-1")
        data = stmt.to_dict()
        data["statement"]["predicate"]["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"] = "9999999"
        report = verify_attestation(data, secret_key="secret-1")
        self.assertFalse(report.valid)
        self.assertFalse(report.signature_valid)

    def test_prompt_and_tool_drift_detection(self):
        stmt = create_attestation(self._sample_material(), secret_key="secret-1")
        report = verify_attestation(
            stmt,
            secret_key="secret-1",
            expected_prompt="Different prompt",
            expected_tools=[ToolManifestEntry(name="read_file", version="1.0.0", sha256="d" * 64)],
            expected_model_digest="e" * 64,
        )
        self.assertFalse(report.valid)
        self.assertEqual(len(report.issues), 3)

    def test_invalid_material_raises_provenance_error(self):
        with self.assertRaises(ProvenanceError):
            create_attestation(
                AgentRunMaterial(
                    model_id="m",
                    model_digest="not-a-sha256",
                    system_prompt="hi",
                    git_commit="abc1234",
                ),
                secret_key="s",
            )
        with self.assertRaises(ProvenanceError):
            create_attestation(
                AgentRunMaterial(
                    model_id="m",
                    model_digest="a" * 64,
                    system_prompt="hi",
                    git_commit="xyz",
                ),
                secret_key="s",
            )

    def test_cli_demo_and_input_sign_and_verify(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        demo_data = json.loads(buf.getvalue())
        self.assertTrue(demo_data["valid_verification"]["valid"])
        self.assertFalse(demo_data["tampered_verification"]["valid"])

        with tempfile.TemporaryDirectory() as tmp:
            mat_path = Path(tmp) / "material.json"
            mat_path.write_text(
                json.dumps(
                    {
                        "model_id": "gemini-2.5-pro",
                        "model_digest": "a" * 64,
                        "system_prompt": "Audit code.",
                        "git_commit": "deadbeef",
                        "tools": [{"name": "grep", "version": "1.0", "sha256": "b" * 64}],
                    }
                ),
                encoding="utf-8",
            )
            out1 = io.StringIO()
            with redirect_stdout(out1):
                rc1 = main(["--input", str(mat_path), "--secret", "s1", "--json"])
            self.assertEqual(rc1, 0)
            att_path = Path(tmp) / "att.json"
            att_path.write_text(out1.getvalue(), encoding="utf-8")

            out2 = io.StringIO()
            with redirect_stdout(out2):
                rc2 = main(["--input", str(att_path), "--secret", "s1", "--json"])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(out2.getvalue())["valid"])


if __name__ == "__main__":
    unittest.main()
