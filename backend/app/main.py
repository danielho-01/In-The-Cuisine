from fastapi import FastAPI

from app.routers.auth import router as auth_router
from app.routers.user import router as user_router
from app.routers.restaurant import router as restaurant_router

app.include_router(
    restaurant_router,
    auth_router,
    user_router,
)

app = FastAPI()


@app.get("/")
def root():
    return {
        "message": "In The Cuisine API"
    }