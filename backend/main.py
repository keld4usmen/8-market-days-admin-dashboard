import os
import logging
import socket
import warnings
from contextlib import asynccontextmanager
from pathlib import Path
from typing import BinaryIO, Literal

import requests
import cloudinary
import cloudinary.uploader

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, UploadFile, File, Depends, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from PIL import Image, UnidentifiedImageError
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import inspect, text
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool
from starlette.routing import Match
from urllib3.exceptions import (
    ConnectTimeoutError,
    MaxRetryError,
    NewConnectionError,
    ReadTimeoutError,
)
from urllib3.util import Timeout
from auth import router as auth_router
from database import Base, engine
import models
from rate_limiting import create_redis_client, get_rate_limit_hmac_secret
from auth import (
    require_password_changed,
    require_password_changed_csrf,
)
from rbac import (
    require_product_decisions,
    require_product_image_management,
)
from security import (
    get_environment,
    get_trusted_frontend_origins,
    require_trusted_origin,
)

MAX_IMAGE_SIZE_BYTES = 10 * 1024 * 1024
IMAGE_READ_CHUNK_SIZE = 64 * 1024
EXPECTED_ALEMBIC_REVISION = "0001_admin_security"
MAX_IMAGE_PIXELS = 40_000_000
FRONTEND_DIST_DIR = Path(__file__).resolve().parent.parent / "dist"
logger = logging.getLogger(__name__)
IMAGE_FORMATS_BY_CONTENT_TYPE = {
    "image/jpeg": "JPEG",
    "image/png": "PNG",
    "image/webp": "WEBP",
}


class InvalidCloudinaryResponse(Exception):
    pass


def validate_image_content(image_file: BinaryIO, content_type: str) -> None:
    expected_format = IMAGE_FORMATS_BY_CONTENT_TYPE[content_type]

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(image_file) as image:
                _validate_image_properties(image, expected_format)
                image.verify()

            image_file.seek(0)
            with Image.open(image_file) as image:
                _validate_image_properties(image, expected_format)
                image.load()
    except HTTPException:
        raise
    except (
        EOFError,
        Image.DecompressionBombError,
        Image.DecompressionBombWarning,
        OSError,
        SyntaxError,
        UnidentifiedImageError,
        ValueError,
    ) as exc:
        raise HTTPException(
            status_code=400,
            detail="The uploaded file is not a valid supported image.",
        ) from exc


def _is_cloudinary_timeout(exception: BaseException) -> bool:
    pending = [exception]
    visited = set()

    while pending:
        current = pending.pop()
        if id(current) in visited:
            continue
        visited.add(id(current))

        if isinstance(current, ReadTimeoutError):
            return True
        if (
            isinstance(current, ConnectTimeoutError)
            and not isinstance(current, NewConnectionError)
        ):
            return True
        if isinstance(current, socket.timeout):
            return True

        for chained_exception in (
            current.__cause__,
            current.__context__,
        ):
            if isinstance(chained_exception, BaseException):
                pending.append(chained_exception)

        if isinstance(current, MaxRetryError):
            if isinstance(current.reason, BaseException):
                pending.append(current.reason)

    return False


def _validate_image_properties(
    image: Image.Image,
    expected_format: str,
) -> None:
    if image.format != expected_format:
        raise HTTPException(
            status_code=400,
            detail="The image content does not match its declared content type.",
        )

    if image.width * image.height > MAX_IMAGE_PIXELS:
        raise HTTPException(
            status_code=400,
            detail="Image dimensions exceed the supported pixel limit.",
        )

    if (
        getattr(image, "is_animated", False)
        or getattr(image, "n_frames", 1) != 1
    ):
        raise HTTPException(
            status_code=400,
            detail="Animated images are not supported.",
        )

# Load environment variables
env_path = Path(__file__).with_name(".env")
load_dotenv(env_path)

# Configure Cloudinary
cloudinary.config(
    cloud_name=os.getenv("CLOUDINARY_CLOUD_NAME"),
    api_key=os.getenv("CLOUDINARY_API_KEY"),
    api_secret=os.getenv("CLOUDINARY_API_SECRET"),
    secure=True
)

def initialize_security_database():
    Base.metadata.create_all(bind=engine)


def verify_production_database_revision():
    try:
        with engine.connect() as connection:
            if not inspect(connection).has_table("alembic_version"):
                raise RuntimeError(
                    "Production database is missing the Alembic revision table."
                )

            revisions = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalars().all()
    except SQLAlchemyError:
        raise RuntimeError(
            "Unable to verify the production database migration revision."
        ) from None

    if not revisions:
        raise RuntimeError(
            "Production database has no recorded Alembic revision."
        )
    if len(revisions) != 1:
        raise RuntimeError(
            "Production database has an unexpected number of Alembic revisions."
        )
    if revisions[0] != EXPECTED_ALEMBIC_REVISION:
        raise RuntimeError(
            "Production database Alembic revision is unsupported."
        )


@asynccontextmanager
async def lifespan(app: FastAPI):
    environment = get_environment()
    app.state.redis_client = None
    app.state.rate_limit_hmac_secret = None
    redis_client = None

    try:
        if environment == "production":
            verify_production_database_revision()
        else:
            initialize_security_database()

        redis_client = create_redis_client(environment)
        app.state.redis_client = redis_client
        if redis_client is not None:
            app.state.rate_limit_hmac_secret = get_rate_limit_hmac_secret()
        yield
    finally:
        try:
            if redis_client is not None:
                await redis_client.close()
        finally:
            app.state.redis_client = None
            app.state.rate_limit_hmac_secret = None


app = FastAPI(
    title="8 Market Days Admin API",
    description="Backend API for marketplace administration",
    version="1.1.0",
    lifespan=lifespan,
)


app.include_router(auth_router)

try:
    FRONTEND_ORIGINS = get_trusted_frontend_origins()
except ValueError as exc:
    raise RuntimeError(str(exc)) from exc

app.add_middleware(
    CORSMiddleware,
    allow_origins=FRONTEND_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=[
    "Content-Type",
    "Authorization",
    "X-8MD-Admin-Key",
    "X-CSRF-Token"
],
)

@app.get("/")
def home():
    index_file = FRONTEND_DIST_DIR / "index.html"
    if not FRONTEND_DIST_DIR.is_dir() or not index_file.is_file():
        raise HTTPException(
            status_code=503,
            detail="Frontend assets are unavailable.",
        )
    return FileResponse(index_file)


@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "application": "8 Market Days Admin Dashboard"
    }


@app.get("/api/products")
def get_products(
    admin=Depends(require_password_changed),
):
    webhook_url = os.getenv("N8N_PRODUCTS_URL")
    header_name = os.getenv("N8N_ADMIN_HEADER_NAME")
    header_value = os.getenv("N8N_ADMIN_HEADER_VALUE")

    if not all([webhook_url, header_name, header_value]):
        raise HTTPException(
            status_code=500,
            detail="n8n connection settings are missing. Check backend .env."
        )

    headers = {header_name: header_value}

    try:
        response = requests.get(
            webhook_url,
            headers=headers,
            timeout=30
        )
        response.raise_for_status()
        return response.json()

    except requests.exceptions.Timeout:
        raise HTTPException(
            status_code=504,
            detail="The n8n server took too long to respond."
        )

    except requests.exceptions.HTTPError as exc:
        raise HTTPException(
            status_code=502,
            detail=f"n8n returned an HTTP error: {exc.response.status_code}"
        )

    except requests.exceptions.RequestException as exc:
        print(
            f"n8n connection diagnostic: "
            f"{type(exc).__name__}: {exc}"
        )
        raise HTTPException(
            status_code=502,
            detail="Could not connect to the n8n server."
        )

    except ValueError:
        raise HTTPException(
            status_code=502,
            detail="n8n returned an invalid JSON response."
        )


@app.post("/api/upload-image")
async def upload_product_image(
    file: UploadFile = File(...),
    admin=Depends(require_password_changed_csrf),
    trusted_origin=Depends(require_trusted_origin),
    authorized_admin=Depends(require_product_image_management),
):
    try:
        # Check Cloudinary configuration
        cloud_name = os.getenv("CLOUDINARY_CLOUD_NAME")
        api_key = os.getenv("CLOUDINARY_API_KEY")
        api_secret = os.getenv("CLOUDINARY_API_SECRET")

        if not all([cloud_name, api_key, api_secret]):
            raise HTTPException(
                status_code=500,
                detail="Cloudinary settings are missing from backend .env."
            )

        # Allow common product image formats
        if file.content_type not in IMAGE_FORMATS_BY_CONTENT_TYPE:
            raise HTTPException(
                status_code=400,
                detail="Only JPG, PNG and WEBP images are allowed."
            )

        image_size = 0
        while True:
            read_size = min(
                IMAGE_READ_CHUNK_SIZE,
                MAX_IMAGE_SIZE_BYTES - image_size + 1,
            )
            chunk = await file.read(read_size)
            if not chunk:
                break

            image_size += len(chunk)
            if image_size > MAX_IMAGE_SIZE_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail="Image must not exceed 10 MB."
                )

        if image_size == 0:
            raise HTTPException(
                status_code=400,
                detail="The uploaded file is empty."
            )

        await file.seek(0)
        validate_image_content(file.file, file.content_type)
        await file.seek(0)

        # Keep the upload stream open until the worker thread finishes.
        result = await run_in_threadpool(
            cloudinary.uploader.upload,
            file.file,
            folder="8-market-days/products",
            resource_type="image",
            timeout=Timeout(connect=10, read=60),
        )

        if (
            not isinstance(result, dict)
            or not isinstance(result.get("secure_url"), str)
            or not result["secure_url"].strip()
            or not isinstance(result.get("public_id"), str)
            or not result["public_id"].strip()
        ):
            raise InvalidCloudinaryResponse()

        return {
            "success": True,
            "message": "Product image uploaded successfully.",
            "image_url": result["secure_url"],
            "public_id": result["public_id"],
            "format": result.get("format"),
            "size": result.get("bytes")
        }
    except HTTPException:
        raise
    except Exception as exc:
        category = (
            "timeout"
            if _is_cloudinary_timeout(exc)
            else (
                "invalid_response"
                if isinstance(exc, InvalidCloudinaryResponse)
                else "upstream_error"
            )
        )
        logger.error(
            "cloudinary_upload_failed category=%s exception_class=%s",
            category,
            type(exc).__name__,
        )
        if category == "timeout":
            raise HTTPException(
                status_code=504,
                detail="Image upload timed out.",
            ) from None
        raise HTTPException(
            status_code=502,
            detail="Image upload failed.",
        ) from None
    finally:
        await file.close()
    # Request model for updating a product image
class ProductImageUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    row_number: int = Field(ge=2)
    image_url: str = Field(min_length=1, max_length=2048)


# Update product image URL through n8n
@app.post("/api/products/update-image")
def update_product_image(
    data: ProductImageUpdate,
    admin=Depends(require_password_changed_csrf),
    trusted_origin=Depends(require_trusted_origin),
    authorized_admin=Depends(require_product_image_management),
):

    webhook_url = os.getenv("N8N_UPDATE_IMAGE_URL")
    header_name = os.getenv("N8N_ADMIN_HEADER_NAME")
    header_value = os.getenv("N8N_ADMIN_HEADER_VALUE")

    if not all([webhook_url, header_name, header_value]):
        raise HTTPException(
            status_code=500,
            detail="n8n image update settings are missing."
        )

    if data.row_number < 2:
        raise HTTPException(
            status_code=400,
            detail="Invalid spreadsheet row number."
        )

    if not data.image_url.startswith("https://res.cloudinary.com/"):
        raise HTTPException(
            status_code=400,
            detail="Invalid Cloudinary image URL."
        )

    headers = {
        header_name: header_value
    }

    payload = {
        "row_number": data.row_number,
        "image_url": data.image_url
    }

    try:
        response = requests.post(
            webhook_url,
            headers=headers,
            json=payload,
            timeout=30
        )

        response.raise_for_status()

        result = response.json()

        if result.get("success") is not True:
            raise HTTPException(
                status_code=502,
                detail="n8n did not confirm the image update."
            )

        return result

    except requests.exceptions.Timeout:
        raise HTTPException(
            status_code=504,
            detail="The n8n image update request timed out."
        )

    except requests.exceptions.HTTPError as exc:
        raise HTTPException(
            status_code=502,
            detail=f"n8n returned HTTP error: {exc.response.status_code}"
        )

    except requests.exceptions.RequestException:
        raise HTTPException(
            status_code=502,
            detail="Could not connect to the n8n image update workflow."
        )

    except ValueError:
        raise HTTPException(
            status_code=502,
            detail="n8n returned an invalid JSON response."
         )
class ProductStatusUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    product_id: str = Field(min_length=1, max_length=120)
    row_number: int = Field(ge=2)
    product_name: str = Field(default="", max_length=200)
    decision: Literal["approved", "rejected"]
    admin_identity: str = Field(default="Administrator", max_length=150)
    admin_notes: str = Field(default="", max_length=2000)

    @field_validator("decision", mode="before")
    @classmethod
    def normalize_decision(cls, value):
        if isinstance(value, str):
            return value.strip().lower()
        return value

@app.post("/api/products/update-status")
def update_product_status(
    data: ProductStatusUpdate,
    admin=Depends(require_password_changed_csrf),
    trusted_origin=Depends(require_trusted_origin),
    authorized_admin=Depends(require_product_decisions),
):
    webhook_url = os.getenv("N8N_UPDATE_STATUS_URL")
    header_name = os.getenv("N8N_ADMIN_HEADER_NAME")
    header_value = os.getenv("N8N_ADMIN_HEADER_VALUE")

    if not webhook_url or not header_name or not header_value:
        raise HTTPException(
            status_code=500,
            detail="Product status update configuration is incomplete."
        )
    product_id = data.product_id.strip()
    decision = data.decision.strip().lower()

    if not product_id:
        raise HTTPException(
            status_code=400,
            detail="Product ID is required."
        )

    if decision not in ["approved", "rejected"]:
        raise HTTPException(
            status_code=400,
            detail="Decision must be approved or rejected."
        )

    headers = {
        header_name: header_value
    }

    payload = {
    "product_id": product_id,
    "row_number": data.row_number,
    "product_name": data.product_name.strip(),
    "decision": decision,
    "admin_identity": admin.full_name,
    "admin_notes": data.admin_notes.strip()
}
    try:
        response = requests.post(
            webhook_url,
            headers=headers,
            json=payload,
            timeout=30
        )

        response.raise_for_status()
        result = response.json()

        if result.get("success") is not True:
            raise HTTPException(
                status_code=502,
                detail="The n8n workflow did not confirm the product update."
            )

        return result

    except requests.exceptions.Timeout:
        raise HTTPException(
            status_code=504,
            detail="The n8n product status update timed out."
        )

    except requests.exceptions.HTTPError:
        raise HTTPException(
            status_code=502,
            detail="The n8n workflow returned an HTTP error."
        )

    except requests.exceptions.RequestException:
        raise HTTPException(
            status_code=502,
            detail="Could not connect to the n8n product status workflow."
        )

    except ValueError:
        raise HTTPException(
            status_code=502,
            detail="The n8n workflow returned an invalid response."
        )


@app.api_route(
    "/{frontend_path:path}",
    methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    include_in_schema=False,
)
def serve_frontend_fallback(frontend_path: str, request: Request):
    allowed_methods = set()
    for route in app.routes:
        match, _ = route.matches(request.scope)
        if match == Match.PARTIAL:
            allowed_methods.update(getattr(route, "methods", set()))
    if allowed_methods:
        raise HTTPException(
            status_code=405,
            detail="Method Not Allowed",
            headers={"Allow": ", ".join(sorted(allowed_methods))},
        )

    if frontend_path == "api" or frontend_path.startswith("api/"):
        raise HTTPException(status_code=404, detail="Not Found")

    if frontend_path in {"docs", "redoc", "openapi.json"} or frontend_path.startswith(
        ("docs/", "redoc/", "openapi.json/")
    ):
        raise HTTPException(status_code=404, detail="Not Found")

    if request.method not in {"GET", "HEAD"}:
        raise HTTPException(status_code=404, detail="Not Found")

    index_file = FRONTEND_DIST_DIR / "index.html"
    if not FRONTEND_DIST_DIR.is_dir() or not index_file.is_file():
        raise HTTPException(
            status_code=503,
            detail="Frontend assets are unavailable.",
        )

    try:
        frontend_root = FRONTEND_DIST_DIR.resolve()
        requested_file = (FRONTEND_DIST_DIR / frontend_path).resolve()
        requested_file.relative_to(frontend_root)
    except (OSError, RuntimeError, ValueError):
        raise HTTPException(status_code=404, detail="Not Found") from None

    if requested_file.is_file():
        return FileResponse(requested_file)

    if (
        frontend_path.startswith("assets/")
        or Path(frontend_path).suffix
        or "text/html" not in request.headers.get("accept", "").lower()
    ):
        raise HTTPException(status_code=404, detail="Not Found")

    return FileResponse(index_file)
