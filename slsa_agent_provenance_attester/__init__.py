"""SLSA / in-toto style provenance attestation generator and verifier for AI agent runs."""
from .core import (
    PREDICATE_TYPE_V1,
    AgentRunMaterial,
    ProvenanceError,
    ProvenanceStatement,
    ToolManifestEntry,
    VerificationReport,
    canonical_json_bytes,
    compute_tools_digest,
    create_attestation,
    sha256_hex,
    verify_attestation,
)

__version__ = "0.1.0"
__all__ = [
    "PREDICATE_TYPE_V1",
    "AgentRunMaterial",
    "ProvenanceError",
    "ProvenanceStatement",
    "ToolManifestEntry",
    "VerificationReport",
    "canonical_json_bytes",
    "compute_tools_digest",
    "create_attestation",
    "sha256_hex",
    "verify_attestation",
]
