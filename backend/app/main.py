from fastapi import FastAPI

from app.routers.auth import router as auth_router
from app.routers.user import router as user_router

app = FastAPI()

app.include_router(auth_router)
app.include_router(user_router)


@app.get("/")
def root():
    return {
        "message": "In The Cuisine API"
    }