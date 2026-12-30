"""Core SLSA / in-toto provenance attestation builder and verifier."""
import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Union


PREDICATE_TYPE_V1 = "https://slsa.dev/provenance/v1#agent-run"
IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
SHA256_PREFIXED_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
GIT_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")


class ProvenanceError(ValueError):
    """Raised when provenance materials or attestation payloads are malformed."""


def sha256_hex(data: Union[str, bytes]) -> str:
    """Return lowercase hexadecimal SHA-256 digest of text or bytes."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize a JSON-compatible structure into deterministic canonical UTF-8 bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _normalize_sha256(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ProvenanceError(f"{field_name} must be a non-empty SHA-256 string")
    cleaned = value.strip().lower()
    m = SHA256_PREFIXED_RE.match(cleaned)
    if m:
        return m.group(1)
    if HEX_64_RE.match(cleaned):
        return cleaned
    raise ProvenanceError(f"{field_name} must be a 64-char hex or sha256:<hex> digest")


@dataclass(frozen=True)
class ToolManifestEntry:
    """Pinned MCP or agent tool manifest descriptor."""

    name: str
    version: str
    sha256: str

    def normalized(self) -> Dict[str, str]:
        if not self.name or not self.name.strip():
            raise ProvenanceError("ToolManifestEntry.name cannot be empty")
        if not self.version or not self.version.strip():
            raise ProvenanceError("ToolManifestEntry.version cannot be empty")
        return {
            "name": self.name.strip(),
            "version": self.version.strip(),
            "sha256": _normalize_sha256(self.sha256, f"tools[{self.name}].sha256"),
        }


@dataclass(frozen=True)
class AgentRunMaterial:
    """Inputs defining an exact, reproducible AI agent execution."""

    model_id: str
    model_digest: str
    system_prompt: str
    git_commit: str
    tools: Sequence[ToolManifestEntry] = field(default_factory=tuple)
    environment: Dict[str, str] = field(default_factory=dict)

    def validate(self) -> None:
        if not self.model_id or not self.model_id.strip():
            raise ProvenanceError("model_id must be a non-empty string")
        _normalize_sha256(self.model_digest, "model_digest")
        if not isinstance(self.system_prompt, str) or not self.system_prompt:
            raise ProvenanceError("system_prompt must be a non-empty string")
        if not isinstance(self.git_commit, str) or not GIT_SHA_RE.match(self.git_commit.strip().lower()):
            raise ProvenanceError("git_commit must be a 7-40 character hexadecimal commit SHA")
        for tool in self.tools:
            if not isinstance(tool, ToolManifestEntry):
                raise ProvenanceError("tools items must be ToolManifestEntry instances")
            tool.normalized()


def compute_tools_digest(tools: Sequence[ToolManifestEntry]) -> str:
    """Compute deterministic aggregate SHA-256 over sorted normalized tool entries."""
    normalized = sorted(
        (t.normalized() for t in tools),
        key=lambda item: (item["name"], item["version"], item["sha256"]),
    )
    return sha256_hex(canonical_json_bytes(normalized))


@dataclass(frozen=True)
class ProvenanceStatement:
    """Signed in-toto / SLSA provenance attestation for an agent run."""

    statement_type: str
    predicate_type: str
    subject_name: str
    subject_digest: str
    builder_id: str
    model_id: str
    model_digest: str
    system_prompt_sha256: str
    tools_digest: str
    tools: List[Dict[str, str]]
    git_commit: str
    timestamp: str
    environment: Dict[str, str]
    hmac_signature: str

    def unsigned_payload(self) -> Dict[str, Any]:
        """Return canonical unsigned statement structure used for HMAC signing."""
        return {
            "_type": self.statement_type,
            "subject": [
                {
                    "name": self.subject_name,
                    "digest": {"sha256": self.subject_digest},
                }
            ],
            "predicateType": self.predicate_type,
            "predicate": {
                "buildDefinition": {
                    "buildType": "https://slsa.dev/agent-execution/v1",
                    "externalParameters": {
                        "modelId": self.model_id,
                        "modelDigest": f"sha256:{self.model_digest}",
                        "systemPromptSha256": self.system_prompt_sha256,
                        "toolsDigest": self.tools_digest,
                        "tools": self.tools,
                    },
                    "resolvedDependencies": [
                        {
                            "uri": f"git+commit://{self.git_commit}",
                            "digest": {"gitCommit": self.git_commit},
                        }
                    ],
                },
                "runDetails": {
                    "builder": {"id": self.builder_id},
                    "metadata": {
                        "invocationTime": self.timestamp,
                        "environment": self.environment,
                    },
                },
            },
        }

    def to_dict(self) -> Dict[str, Any]:
        """Serialize statement and detached HMAC signature envelope to dict."""
        return {
            "statement": self.unsigned_payload(),
            "signature": {
                "algorithm": "hmac-sha256",
                "value": self.hmac_signature,
            },
        }

    @classmethod
    def from_dict(cls, payload: Dict[str, Any]) -> "ProvenanceStatement":
        """Parse and validate a serialized provenance envelope dict."""
        if not isinstance(payload, dict):
            raise ProvenanceError("Attestation payload must be a JSON object")
        stmt = payload.get("statement")
        sig = payload.get("signature")
        if not isinstance(stmt, dict) or not isinstance(sig, dict):
            raise ProvenanceError("Attestation must contain 'statement' and 'signature' objects")
        try:
            subj = stmt["subject"][0]
            subj_name = str(subj["name"])
            subj_digest = _normalize_sha256(str(subj["digest"]["sha256"]), "subject.digest.sha256")
            pred = stmt["predicate"]
            ext = pred["buildDefinition"]["externalParameters"]
            deps = pred["buildDefinition"]["resolvedDependencies"][0]
            run_details = pred["runDetails"]
            builder_id = str(run_details["builder"]["id"])
            timestamp = str(run_details["metadata"]["invocationTime"])
            env = dict(run_details["metadata"].get("environment") or {})
            sig_alg = str(sig.get("algorithm", "")).lower()
            if sig_alg != "hmac-sha256":
                raise ProvenanceError(f"Unsupported signature algorithm: {sig_alg}")
            sig_val = _normalize_sha256(str(sig["value"]), "signature.value")
            tools = [
                ToolManifestEntry(
                    name=str(t["name"]),
                    version=str(t["version"]),
                    sha256=str(t["sha256"]),
                ).normalized()
                for t in ext.get("tools", [])
            ]
            return cls(
                statement_type=str(stmt["_type"]),
                predicate_type=str(stmt["predicateType"]),
                subject_name=subj_name,
                subject_digest=subj_digest,
                builder_id=builder_id,
                model_id=str(ext["modelId"]),
                model_digest=_normalize_sha256(str(ext["modelDigest"]), "modelDigest"),
                system_prompt_sha256=_normalize_sha256(str(ext["systemPromptSha256"]), "systemPromptSha256"),
                tools_digest=_normalize_sha256(str(ext["toolsDigest"]), "toolsDigest"),
                tools=tools,
                git_commit=str(deps["digest"]["gitCommit"]).strip().lower(),
                timestamp=timestamp,
                environment={str(k): str(v) for k, v in env.items()},
                hmac_signature=sig_val,
            )
        except (KeyError, IndexError, TypeError) as exc:
            raise ProvenanceError(f"Malformed provenance statement structure: {exc}") from exc


@dataclass(frozen=True)
class VerificationReport:
    """Outcome of cryptographic and material drift verification."""

    valid: bool
    signature_valid: bool
    tools_digest_valid: bool
    issues: List[str]
    computed_signature: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "signature_valid": self.signature_valid,
            "tools_digest_valid": self.tools_digest_valid,
            "issues": list(self.issues),
            "computed_signature": self.computed_signature,
        }


def _sign_payload(unsigned: Dict[str, Any], secret_key: Union[str, bytes]) -> str:
    if not secret_key:
        raise ProvenanceError("secret_key must be non-empty")
    key_bytes = secret_key.encode("utf-8") if isinstance(secret_key, str) else secret_key
    return hmac.new(key_bytes, canonical_json_bytes(unsigned), hashlib.sha256).hexdigest()


def create_attestation(
    material: AgentRunMaterial,
    secret_key: Union[str, bytes],
    builder_id: str = "https://github.com/agent-runner/v1",
    subject_name: str = "agent-run-artifact",
    timestamp: Optional[str] = None,
) -> ProvenanceStatement:
    """Build and HMAC-sign a SLSA/in-toto provenance attestation for an agent run."""
    material.validate()
    if not builder_id or not builder_id.strip():
        raise ProvenanceError("builder_id must be non-empty")
    if not subject_name or not subject_name.strip():
        raise ProvenanceError("subject_name must be non-empty")

    norm_model_digest = _normalize_sha256(material.model_digest, "model_digest")
    prompt_hash = sha256_hex(material.system_prompt)
    norm_tools = sorted(
        (t.normalized() for t in material.tools),
        key=lambda item: (item["name"], item["version"], item["sha256"]),
    )
    tools_digest = compute_tools_digest(material.tools)
    git_sha = material.git_commit.strip().lower()
    ts = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    env = {str(k): str(v) for k, v in sorted(material.environment.items())}

    subject_digest = sha256_hex(
        canonical_json_bytes(
            {
                "model_id": material.model_id.strip(),
                "model_digest": norm_model_digest,
                "prompt": prompt_hash,
                "tools": tools_digest,
                "git_commit": git_sha,
            }
        )
    )

    draft = ProvenanceStatement(
        statement_type=IN_TOTO_STATEMENT_TYPE,
        predicate_type=PREDICATE_TYPE_V1,
        subject_name=subject_name.strip(),
        subject_digest=subject_digest,
        builder_id=builder_id.strip(),
        model_id=material.model_id.strip(),
        model_digest=norm_model_digest,
        system_prompt_sha256=prompt_hash,
        tools_digest=tools_digest,
        tools=norm_tools,
        git_commit=git_sha,
        timestamp=ts,
        environment=env,
        hmac_signature="0" * 64,
    )
    signature = _sign_payload(draft.unsigned_payload(), secret_key)
    return ProvenanceStatement(
        statement_type=draft.statement_type,
        predicate_type=draft.predicate_type,
        subject_name=draft.subject_name,
        subject_digest=draft.subject_digest,
        builder_id=draft.builder_id,
        model_id=draft.model_id,
        model_digest=draft.model_digest,
        system_prompt_sha256=draft.system_prompt_sha256,
        tools_digest=draft.tools_digest,
        tools=draft.tools,
        git_commit=draft.git_commit,
        timestamp=draft.timestamp,
        environment=draft.environment,
        hmac_signature=signature,
    )


def verify_attestation(
    attestation: Union[ProvenanceStatement, Dict[str, Any]],
    secret_key: Union[str, bytes],
    expected_prompt: Optional[str] = None,
    expected_tools: Optional[Sequence[ToolManifestEntry]] = None,
    expected_model_digest: Optional[str] = None,
) -> VerificationReport:
    """Verify HMAC signature, internal tool digest consistency, and optional material pins."""
    stmt = attestation if isinstance(attestation, ProvenanceStatement) else ProvenanceStatement.from_dict(attestation)
    issues: List[str] = []

    computed_sig = _sign_payload(stmt.unsigned_payload(), secret_key)
    sig_valid = hmac.compare_digest(computed_sig, stmt.hmac_signature)
    if not sig_valid:
        issues.append("HMAC-SHA256 signature mismatch: attestation may be tampered or wrong key")

    if stmt.predicate_type != PREDICATE_TYPE_V1:
        issues.append(f"Unexpected predicateType: {stmt.predicate_type}")

    recomputed_tools_digest = compute_tools_digest(
        [ToolManifestEntry(name=t["name"], version=t["version"], sha256=t["sha256"]) for t in stmt.tools]
    )
    tools_digest_valid = hmac.compare_digest(recomputed_tools_digest, stmt.tools_digest)
    if not tools_digest_valid:
        issues.append("toolsDigest does not match serialized tool manifest entries")

    if expected_prompt is not None:
        exp_prompt_hash = sha256_hex(expected_prompt)
        if not hmac.compare_digest(exp_prompt_hash, stmt.system_prompt_sha256):
            issues.append("System prompt SHA-256 drift detected")

    if expected_tools is not None:
        exp_tools_hash = compute_tools_digest(expected_tools)
        if not hmac.compare_digest(exp_tools_hash, stmt.tools_digest):
            issues.append("MCP tool manifest digest drift detected")

    if expected_model_digest is not None:
        exp_model = _normalize_sha256(expected_model_digest, "expected_model_digest")
        if not hmac.compare_digest(exp_model, stmt.model_digest):
            issues.append("Model digest mismatch detected")

    return VerificationReport(
        valid=len(issues) == 0,
        signature_valid=sig_valid,
        tools_digest_valid=tools_digest_valid,
        issues=issues,
        computed_signature=computed_sig,
    )
