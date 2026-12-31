from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.routers.auth import router as auth_router
from app.routers.dietary_requirement import router as dietary_requirement_router
from app.routers.menu_item import router as menu_item_router
from app.routers.restaurant import router as restaurant_router
from app.routers.social_auth import router as social_auth_router
from app.routers.user import router as user_router

app = FastAPI(
    title="In-The-Cuisine API",
)

# Configure CORS origins for frontend communication
origins = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(user_router)
app.include_router(restaurant_router)
app.include_router(menu_item_router)
app.include_router(dietary_requirement_router)
app.include_router(social_auth_router)

@app.get("/")
def root():
    return {
        "message": "In The Cuisine API"
    }