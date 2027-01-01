from pydantic import (
    BaseModel,
    ConfigDict,
)


class DietaryRequirementBase(BaseModel):
    name: str


class DietaryRequirementCreate(
    DietaryRequirementBase,
):
    pass


class DietaryRequirementUpdate(
    BaseModel,
):
    name: str | None = None


class DietaryRequirementResponse(
    DietaryRequirementBase,
):
    id: int

    model_config = ConfigDict(
        from_attributes=True,
    )
