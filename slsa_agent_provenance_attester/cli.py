"""CLI entrypoint for slsa-agent-provenance-attester."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import (
    AgentRunMaterial,
    ProvenanceError,
    ToolManifestEntry,
    create_attestation,
    verify_attestation,
)


def _run_demo() -> Dict[str, Any]:
    secret = "demo-signing-secret"
    material = AgentRunMaterial(
        model_id="gemini-2.5-pro",
        model_digest="sha256:" + "1" * 64,
        system_prompt="Verify repository security policies before merge.",
        git_commit="a1b2c3d4e5f67890",
        tools=[
            ToolManifestEntry(name="git_diff", version="1.2.0", sha256="2" * 64),
            ToolManifestEntry(name="policy_lint", version="0.9.1", sha256="3" * 64),
        ],
        environment={"ci": "github-actions", "python": "3.11"},
    )
    stmt = create_attestation(material, secret_key=secret, timestamp="2026-12-30T00:00:00Z")
    valid_report = verify_attestation(stmt, secret_key=secret)
    tampered = stmt.to_dict()
    tampered["statement"]["predicate"]["buildDefinition"]["externalParameters"]["modelId"] = "untrusted-model"
    tampered_report = verify_attestation(tampered, secret_key=secret)
    return {
        "demo": True,
        "attestation": stmt.to_dict(),
        "valid_verification": valid_report.to_dict(),
        "tampered_verification": tampered_report.to_dict(),
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="slsa-agent-provenance-attester",
        description="Generate and verify SLSA / in-toto provenance attestations for AI agent runs.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in sign + tamper-verify demo")
    parser.add_argument("--input", type=str, help="Path to JSON input (material spec or signed attestation)")
    parser.add_argument("--secret", type=str, default="default-dev-secret", help="HMAC-SHA256 signing secret")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    if args.demo:
        out = _run_demo()
        if args.json:
            print(json.dumps(out, indent=2))
        else:
            print(
                f"demo valid={out['valid_verification']['valid']} "
                f"tampered_valid={out['tampered_verification']['valid']} "
                f"prompt_sha256={out['attestation']['statement']['predicate']['buildDefinition']['externalParameters']['systemPromptSha256'][:16]}"
            )
        return 0

    if not args.input:
        parser.error("Provide --input <path> or --demo")

    try:
        payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
        if isinstance(payload, dict) and "statement" in payload and "signature" in payload:
            report = verify_attestation(payload, secret_key=args.secret)
            result = report.to_dict()
            ok = report.valid
        elif isinstance(payload, dict):
            tools = [
                ToolManifestEntry(
                    name=str(t["name"]),
                    version=str(t["version"]),
                    sha256=str(t["sha256"]),
                )
                for t in payload.get("tools", [])
            ]
            material = AgentRunMaterial(
                model_id=str(payload["model_id"]),
                model_digest=str(payload["model_digest"]),
                system_prompt=str(payload["system_prompt"]),
                git_commit=str(payload["git_commit"]),
                tools=tools,
                environment=dict(payload.get("environment") or {}),
            )
            stmt = create_attestation(material, secret_key=args.secret)
            result = stmt.to_dict()
            ok = True
        else:
            raise ProvenanceError("Input JSON must be an object")
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ProvenanceError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"ok={ok} keys={sorted(result.keys())}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
