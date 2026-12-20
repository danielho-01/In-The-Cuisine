from pydantic import BaseModel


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

    class Config:
        from_attributes = True