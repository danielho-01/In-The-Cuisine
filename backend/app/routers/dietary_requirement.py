# backend\app\routers\dietary_requirement.py
from typing import Annotated

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
)
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.dietary_requirement import DietaryRequirement
from app.schemas.dietary_requirement import (
    DietaryRequirementCreate,
    DietaryRequirementResponse,
    DietaryRequirementUpdate,
)

router = APIRouter(
    prefix="/dietary-requirements",
    tags=["Dietary Requirements"],
)


@router.post(
    "/",
    response_model=DietaryRequirementResponse,
    status_code=201,
)
def create_dietary_requirement(
    payload: DietaryRequirementCreate,
    db: Annotated[
        Session,
        Depends(get_db),
    ],
):
    name = payload.name.strip()

    existing = (
        db.query(DietaryRequirement)
        .filter(
            func.lower(DietaryRequirement.name)
            == name.lower()
        )
        .first()
    )

    if existing:
        raise HTTPException(
            status_code=400,
            detail="Dietary requirement already exists",
        )

    dietary_requirement = DietaryRequirement(
        name=name,
    )

    db.add(dietary_requirement)
    db.commit()
    db.refresh(dietary_requirement)

    return dietary_requirement


@router.get(
    "/",
    response_model=list[DietaryRequirementResponse],
)
def get_dietary_requirements(
    db: Annotated[Session, Depends(get_db)],
):
    return db.query(
        DietaryRequirement
    ).all()


@router.get(
    "/{dietary_requirement_id}",
    response_model=DietaryRequirementResponse,
)
def get_dietary_requirement(
    dietary_requirement_id: int,
    db: Annotated[Session, Depends(get_db)],
):
    dietary_requirement = (
        db.query(DietaryRequirement)
        .filter(
            DietaryRequirement.id
            == dietary_requirement_id
        )
        .first()
    )

    if not dietary_requirement:
        raise HTTPException(
            status_code=404,
            detail="Dietary requirement not found",
        )

    return dietary_requirement


@router.put(
    "/{dietary_requirement_id}",
    response_model=DietaryRequirementResponse,
)
def update_dietary_requirement(
    dietary_requirement_id: int,
    payload: DietaryRequirementUpdate,
    db: Annotated[Session, Depends(get_db)],
):
    dietary_requirement = (
        db.query(DietaryRequirement)
        .filter(
            DietaryRequirement.id
            == dietary_requirement_id
        )
        .first()
    )

    if not dietary_requirement:
        raise HTTPException(
            status_code=404,
            detail="Dietary requirement not found",
        )

    if payload.name is not None:
        name = payload.name.strip()

        existing = (
            db.query(DietaryRequirement)
            .filter(
                func.lower(DietaryRequirement.name)
                == name.lower(),
                DietaryRequirement.id
                != dietary_requirement_id,
            )
            .first()
        )

        if existing:
            raise HTTPException(
                status_code=400,
                detail="Dietary requirement already exists",
            )

        dietary_requirement.name = name

    db.commit()
    db.refresh(dietary_requirement)

    return dietary_requirement


@router.delete(
    "/{dietary_requirement_id}",
    status_code=204,
)
def delete_dietary_requirement(
    dietary_requirement_id: int,
    db: Annotated[Session, Depends(get_db)],
):
    dietary_requirement = (
        db.query(DietaryRequirement)
        .filter(
            DietaryRequirement.id
            == dietary_requirement_id
        )
        .first()
    )

    if not dietary_requirement:
        raise HTTPException(
            status_code=404,
            detail="Dietary requirement not found",
        )

    db.delete(dietary_requirement)
    db.commit()