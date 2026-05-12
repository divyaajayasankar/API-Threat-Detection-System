"""
Module 2: JWT Authentication Utilities
Handles token creation, verification, and the /auth/token endpoint.
"""

import os
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, HTTPException, status, Depends
from fastapi.security import OAuth2PasswordRequestForm

from app.models import TokenResponse
from app.utils.logger import setup_logger

logger = setup_logger(__name__)

# JWT Configuration
SECRET_KEY = os.getenv(
    "JWT_SECRET_KEY",
    "dev-secret-change-in-production-please"
)

ALGORITHM = "HS256"

ACCESS_TOKEN_EXPIRE_MINUTES = int(
    os.getenv("JWT_EXPIRE_MINUTES", "60")
)

# Demo Users
DEMO_USERS = {
    "admin": {
        "password": "admin123",
        "role": "admin"
    },

    "analyst": {
        "password": "analyst123",
        "role": "analyst"
    },
}

# Router
router = APIRouter(
    prefix="/auth",
    tags=["Authentication"]
)


# Create JWT Token
def create_access_token(
    data: dict,
    expires_delta: Optional[timedelta] = None
) -> str:

    try:
        from jose import jwt

    except ImportError:
        raise RuntimeError(
            "python-jose is not installed.\n"
            "Run:\n"
            "pip install python-jose[cryptography]"
        )

    to_encode = data.copy()

    expire = datetime.now(timezone.utc) + (
        expires_delta or timedelta(
            minutes=ACCESS_TOKEN_EXPIRE_MINUTES
        )
    )

    to_encode.update({
        "exp": expire,
        "iat": datetime.now(timezone.utc)
    })

    encoded_jwt = jwt.encode(
        to_encode,
        SECRET_KEY,
        algorithm=ALGORITHM
    )

    return encoded_jwt


# Verify JWT Token
def verify_token(token: str) -> dict:

    try:
        from jose import JWTError, jwt

        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM]
        )

        username = payload.get("sub")

        if username is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token",
                headers={
                    "WWW-Authenticate": "Bearer"
                },
            )

        return payload

    except JWTError:

        logger.warning("JWT verification failed")

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={
                "WWW-Authenticate": "Bearer"
            },
        )


# Login Endpoint
@router.post(
    "/token",
    response_model=TokenResponse,
    summary="Obtain JWT access token",
)
async def login(
    form_data: OAuth2PasswordRequestForm = Depends()
) -> TokenResponse:

    user = DEMO_USERS.get(form_data.username)

    if (
        not user or
        user["password"] != form_data.password
    ):

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={
                "WWW-Authenticate": "Bearer"
            },
        )

    access_token = create_access_token(
        data={
            "sub": form_data.username,
            "role": user["role"]
        }
    )

    logger.info(
        f"Token issued for user: {form_data.username}"
    )

    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )