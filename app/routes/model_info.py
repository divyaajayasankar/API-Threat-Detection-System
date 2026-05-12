from fastapi import APIRouter

router = APIRouter()

@router.get("/model-info")
async def model_info():
    return {
        "model": "Threat Detection Model",
        "status": "running"
    }