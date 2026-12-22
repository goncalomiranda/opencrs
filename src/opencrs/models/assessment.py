"""Structured investigation assessments."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class EvidenceReference(BaseModel):
    """A range of repository lines actually collected during the investigation."""

    model_config = ConfigDict(extra="forbid")

    path: str = Field(min_length=1, max_length=1000)
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)

    @model_validator(mode="after")
    def valid_range(self) -> "EvidenceReference":
        if self.end_line < self.start_line or self.end_line - self.start_line >= 100:
            raise ValueError("Evidence range must contain between 1 and 100 lines")
        return self


class Assessment(BaseModel):
    """Evidence-backed assessment of one SARIF finding."""

    model_config = ConfigDict(extra="forbid")

    finding_reference: str
    applicability: Literal["likely applicable", "likely not applicable", "inconclusive"]
    confidence: Literal["low", "medium", "high"]
    summary: str = Field(min_length=1)
    evidence: list[EvidenceReference]
    recommended_remediation: str = Field(min_length=1)
    remaining_uncertainties: list[str]

    @model_validator(mode="after")
    def require_evidence(self) -> "Assessment":
        if self.applicability != "inconclusive" and not self.evidence:
            raise ValueError("A conclusion requires repository evidence")
        if self.applicability == "inconclusive" and not self.remaining_uncertainties:
            raise ValueError("An inconclusive assessment requires remaining uncertainties")
        return self
