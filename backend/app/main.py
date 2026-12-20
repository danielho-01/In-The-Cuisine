from fastapi import FastAPI

from app.routers.auth import router as auth_router
from app.routers.user import router as user_router
from app.routers.restaurant import router as restaurant_router
from app.routers.menu_item import router as menu_item_router
from app.routers.dietary_requirement import router as dietary_requirement_router

app = FastAPI(
    title="In The Cuisine API",
)

app.include_router(auth_router)
app.include_router(user_router)
app.include_router(restaurant_router)
app.include_router(menu_item_router)
app.include_router(dietary_requirement_router)

@app.get("/")
def root():
    return {
        "message": "In The Cuisine API"
    }