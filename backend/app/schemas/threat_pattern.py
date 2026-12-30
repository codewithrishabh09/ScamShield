from decimal import Decimal
from typing import Annotated
import uuid
import re

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


THREAT_PATTERN_MAX_LENGTH = 500
THREAT_PATTERN_DESCRIPTION_MAX_LENGTH = 1000

ALLOWED_SEVERITIES = {
    "low",
    "medium",
    "high",
    "critical",
}


class ThreatPatternBase(BaseModel):
    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )

    name: str = Field(
        min_length=1,
        max_length=150,
    )

    category: str = Field(
        min_length=1,
        max_length=50,
    )

    pattern: str = Field(
        min_length=1,
        max_length=THREAT_PATTERN_MAX_LENGTH,
    )

    severity: str = Field(
        min_length=1,
        max_length=20,
    )

    score_weight: Annotated[
        Decimal,
        Field(
            gt=Decimal("0"),
            le=Decimal("100"),
        ),
    ]

    description: str | None = Field(
        default=None,
        max_length=THREAT_PATTERN_DESCRIPTION_MAX_LENGTH,
    )

    @field_validator("name", "category", "pattern", "severity")
    @classmethod
    def validate_required_strings(cls, value: str) -> str:
        value = value.strip()

        if not value:
            raise ValueError("Value cannot be empty.")

        return value

    @field_validator("severity")
    @classmethod
    def validate_severity(cls, value: str) -> str:
        value = value.lower().strip()

        if value not in ALLOWED_SEVERITIES:
            allowed = ", ".join(sorted(ALLOWED_SEVERITIES))
            raise ValueError(
                f"Severity must be one of: {allowed}."
            )

        return value

    @field_validator("pattern")
    @classmethod
    def validate_regex(cls, value: str) -> str:
        value = value.strip()

        try:
            re.compile(value)
        except re.error as exc:
            raise ValueError(
                f"Invalid regular expression: {exc}."
            ) from exc

        return value

    @field_validator("description")
    @classmethod
    def validate_description(cls, value: str | None) -> str | None:
        if value is None:
            return None

        value = value.strip()

        return value or None


class ThreatPatternCreate(ThreatPatternBase):
    pass


class ThreatPatternUpdate(BaseModel):
    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )

    name: str | None = Field(
        default=None,
        min_length=1,
        max_length=150,
    )

    category: str | None = Field(
        default=None,
        min_length=1,
        max_length=50,
    )

    pattern: str | None = Field(
        default=None,
        min_length=1,
        max_length=THREAT_PATTERN_MAX_LENGTH,
    )

    severity: str | None = Field(
        default=None,
        min_length=1,
        max_length=20,
    )

    score_weight: Annotated[
        Decimal | None,
        Field(
            default=None,
            gt=Decimal("0"),
            le=Decimal("100"),
        ),
    ]

    description: str | None = Field(
        default=None,
        max_length=THREAT_PATTERN_DESCRIPTION_MAX_LENGTH,
    )

    @field_validator("name", "category", "pattern", "severity")
    @classmethod
    def validate_optional_strings(cls, value: str | None) -> str | None:
        if value is None:
            return None

        value = value.strip()

        if not value:
            raise ValueError("Value cannot be empty.")

        return value

    @field_validator("severity")
    @classmethod
    def validate_severity(cls, value: str | None) -> str | None:
        if value is None:
            return None

        value = value.lower().strip()

        if value not in ALLOWED_SEVERITIES:
            allowed = ", ".join(sorted(ALLOWED_SEVERITIES))
            raise ValueError(
                f"Severity must be one of: {allowed}."
            )

        return value

    @field_validator("pattern")
    @classmethod
    def validate_regex(cls, value: str | None) -> str | None:
        if value is None:
            return None

        value = value.strip()

        try:
            re.compile(value)
        except re.error as exc:
            raise ValueError(
                f"Invalid regular expression: {exc}."
            ) from exc

        return value

    @field_validator("description")
    @classmethod
    def validate_description(cls, value: str | None) -> str | None:
        if value is None:
            return None

        value = value.strip()

        return value or None

    @model_validator(mode="after")
    def validate_at_least_one_field(self):
        if not self.model_fields_set:
            raise ValueError(
                "At least one field must be provided for update."
            )

        return self


class ThreatPatternResponse(BaseModel):
    model_config = ConfigDict(
        from_attributes=True,
    )

    id: uuid.UUID
    name: str
    category: str
    pattern: str
    severity: str
    score_weight: Decimal
    description: str | None
    is_active: bool


class ThreatPatternListResponse(BaseModel):
    items: list[ThreatPatternResponse]
    total: int
    page: int
    page_size: int
    pages: int