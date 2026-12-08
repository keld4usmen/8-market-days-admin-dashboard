import asyncio
from io import BytesIO
import logging
import os
from pathlib import Path
import sys
import struct
import threading
import zlib

from cloudinary.exceptions import AuthorizationRequired, Error as CloudinaryError
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import select
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from starlette.datastructures import Headers
from urllib3.exceptions import (
    ConnectTimeoutError,
    MaxRetryError,
    NewConnectionError,
    ReadTimeoutError,
)
from urllib3.util import Timeout

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("FRONTEND_ORIGINS", "http://localhost:5173")
os.environ.setdefault("ALLOW_MISSING_ORIGIN_HEADERS", "false")

import main
from auth import get_login_session_factory
from database import Base, get_db
from models import AdminUser
from rbac import (
    ADMIN,
    LEGACY_MODERATOR_ROLE,
    MODERATOR,
    SUPER_ADMIN,
    VIEWER,
)
from security import hash_password

TRUSTED_ORIGIN = "http://localhost:5173"
PASSWORD = "ValidPassword123"
MUTATION_ROUTES = (
    "/api/products/update-status",
    "/api/upload-image",
    "/api/products/update-image",
)


def make_image_bytes(image_format, *, size=(2, 2), save_all=False):
    output = BytesIO()
    image = Image.new("RGB", size, color=(30, 80, 120))
    if save_all:
        second_frame = Image.new("RGB", size, color=(120, 80, 30))
        image.save(
            output,
            format=image_format,
            save_all=True,
            append_images=[second_frame],
            duration=100,
            loop=0,
        )
    else:
        image.save(output, format=image_format)
    return output.getvalue()


def jpeg_bytes_at_size(target_size):
    jpeg = make_image_bytes("JPEG")
    remaining = target_size - len(jpeg)
    comment_segments = []

    while remaining > 65_537:
        segment_size = 65_537
        leftover = remaining - segment_size
        if 0 < leftover < 4:
            segment_size -= 4 - leftover
        payload_size = segment_size - 4
        comment_segments.append(
            b"\xff\xfe"
            + (payload_size + 2).to_bytes(2, "big")
            + b"\0" * payload_size
        )
        remaining -= segment_size

    payload_size = remaining - 4
    comment_segments.append(
        b"\xff\xfe"
        + (payload_size + 2).to_bytes(2, "big")
        + b"\0" * payload_size
    )

    return jpeg[:2] + b"".join(comment_segments) + jpeg[2:]


def png_with_dimensions(width, height):
    png = bytearray(make_image_bytes("PNG"))
    struct.pack_into(">II", png, 16, width, height)
    checksum = zlib.crc32(png[12:29]) & 0xFFFFFFFF
    struct.pack_into(">I", png, 29, checksum)
    return bytes(png)


@pytest.fixture
def product_client(tmp_path, monkeypatch, request):
    test_params = getattr(request.node, "callspec", None)
    params = test_params.params if test_params else {}
    role = params.get("role", MODERATOR)
    must_change_password = params.get("must_change_password", False)
    test_engine = create_engine(
        f"sqlite:///{tmp_path / 'product-rbac-tests.db'}",
        connect_args={"check_same_thread": False},
    )
    testing_session = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=test_engine,
    )
    Base.metadata.create_all(bind=test_engine)

    db = testing_session()
    admin = AdminUser(
        username="product-user",
        full_name="Product User",
        password_hash=hash_password(PASSWORD),
        role=role,
        is_active=True,
        must_change_password=must_change_password,
    )
    db.add(admin)
    db.commit()
    db.close()

    def override_get_db():
        session = testing_session()
        try:
            yield session
        finally:
            session.close()

    previous_overrides = main.app.dependency_overrides.copy()
    main.app.dependency_overrides[get_db] = override_get_db
    main.app.dependency_overrides[get_login_session_factory] = (
        lambda: testing_session
    )

    for name, value in {
        "ENVIRONMENT": "development",
        "FRONTEND_ORIGINS": TRUSTED_ORIGIN,
        "ALLOW_MISSING_ORIGIN_HEADERS": "false",
        "N8N_PRODUCTS_URL": "https://n8n.example.test/products",
        "N8N_UPDATE_STATUS_URL": "https://n8n.example.test/update-status",
        "N8N_UPDATE_IMAGE_URL": "https://n8n.example.test/update-image",
        "N8N_ADMIN_HEADER_NAME": "X-Admin-Key",
        "N8N_ADMIN_HEADER_VALUE": "test-key",
        "CLOUDINARY_CLOUD_NAME": "test-cloud",
        "CLOUDINARY_API_KEY": "test-key",
        "CLOUDINARY_API_SECRET": "test-secret",
        "UPSTASH_REDIS_REST_URL": "",
        "UPSTASH_REDIS_REST_TOKEN": "",
        "RATE_LIMIT_HMAC_SECRET": "",
    }.items():
        monkeypatch.setenv(name, value)

    client = TestClient(main.app)
    try:
        yield client, testing_session
    finally:
        client.close()
        main.app.dependency_overrides.clear()
        main.app.dependency_overrides.update(previous_overrides)
        test_engine.dispose()


@pytest.fixture
def mocked_integrations(monkeypatch):
    calls = {
        "get": [],
        "post": [],
        "cloudinary": [],
        "cloudinary_positions": [],
        "cloudinary_thread_ids": [],
        "cloudinary_closed_states": [],
    }

    class MockResponse:
        status_code = 200

        def __init__(self, result):
            self.result = result

        def raise_for_status(self):
            return None

        def json(self):
            return self.result

    def mock_get(url, **kwargs):
        calls["get"].append((url, kwargs))
        return MockResponse([{"product_id": "prod-1"}])

    def mock_post(url, **kwargs):
        calls["post"].append((url, kwargs))
        return MockResponse({"success": True})

    def mock_upload(*args, **kwargs):
        uploaded_file = args[0]
        if hasattr(uploaded_file, "read"):
            calls["cloudinary_positions"].append(uploaded_file.tell())
            calls["cloudinary_thread_ids"].append(threading.get_ident())
            calls["cloudinary_closed_states"].append(uploaded_file.closed)
            uploaded_file = uploaded_file.read()
        calls["cloudinary"].append(((uploaded_file,), kwargs))
        return {
            "secure_url": "https://res.cloudinary.com/test/image/upload/example.jpg",
            "public_id": "products/example",
            "format": "jpg",
            "bytes": 12,
        }

    monkeypatch.setattr(main.requests, "get", mock_get)
    monkeypatch.setattr(main.requests, "post", mock_post)
    monkeypatch.setattr(main.cloudinary.uploader, "upload", mock_upload)
    return calls


def login(client):
    response = client.post(
        "/api/auth/login",
        headers={"origin": TRUSTED_ORIGIN},
        json={"username": "product-user", "password": PASSWORD},
    )
    assert response.status_code == 200
    return response.json()["csrf_token"]


def mutation_request(client, route, csrf_token, *, origin=TRUSTED_ORIGIN, csrf=True):
    headers = {"origin": origin}
    if csrf:
        headers["X-CSRF-Token"] = csrf_token

    if route == "/api/upload-image":
        return client.post(
            route,
            headers=headers,
            files={
                "file": (
                    "product.jpg",
                    make_image_bytes("JPEG"),
                    "image/jpeg",
                )
            },
        )
    if route == "/api/products/update-image":
        return client.post(
            route,
            headers=headers,
            json={
                "row_number": 2,
                "image_url": "https://res.cloudinary.com/test/image/upload/example.jpg",
            },
        )
    return client.post(
        route,
        headers=headers,
        json={
            "product_id": "prod-1",
            "row_number": 2,
            "product_name": "Test Product",
            "decision": "approved",
            "admin_identity": "Submitted Administrator",
            "admin_notes": "Reviewed",
        },
    )


@pytest.mark.parametrize(
    ("role", "expected_status"),
    [
        (SUPER_ADMIN, 200),
        (ADMIN, 200),
        (MODERATOR, 200),
        (VIEWER, 403),
    ],
)
@pytest.mark.parametrize("route", MUTATION_ROUTES)
def test_product_mutations_enforce_role_permissions(
    product_client,
    mocked_integrations,
    route,
    role,
    expected_status,
):
    client, _ = product_client
    csrf_token = login(client)

    response = mutation_request(client, route, csrf_token)

    assert response.status_code == expected_status


@pytest.mark.parametrize("role", [SUPER_ADMIN, ADMIN, MODERATOR, VIEWER])
def test_all_canonical_roles_can_read_products(
    product_client,
    mocked_integrations,
    role,
):
    client, _ = product_client
    login(client)

    response = client.get("/api/products")

    assert response.status_code == 200
    assert response.json() == [{"product_id": "prod-1"}]
    assert len(mocked_integrations["get"]) == 1


@pytest.mark.parametrize("route", MUTATION_ROUTES)
@pytest.mark.parametrize("role", [LEGACY_MODERATOR_ROLE])
def test_legacy_product_reviewer_can_use_moderator_mutations(
    product_client,
    mocked_integrations,
    route,
    role,
):
    client, _ = product_client
    csrf_token = login(client)

    response = mutation_request(client, route, csrf_token)

    assert response.status_code == 200


@pytest.mark.parametrize("route", MUTATION_ROUTES)
@pytest.mark.parametrize("csrf_mode", ["missing", "invalid"])
def test_mutations_reject_missing_or_invalid_csrf(
    product_client,
    mocked_integrations,
    route,
    csrf_mode,
):
    client, _ = product_client
    csrf_token = login(client)

    response = mutation_request(
        client,
        route,
        "invalid" if csrf_mode == "invalid" else "",
        csrf=csrf_mode == "invalid",
    )

    assert response.status_code == 403
    assert not mocked_integrations["post"]
    assert not mocked_integrations["cloudinary"]


@pytest.mark.parametrize("route", MUTATION_ROUTES)
def test_mutations_reject_untrusted_origins(
    product_client,
    mocked_integrations,
    route,
):
    client, _ = product_client
    csrf_token = login(client)

    response = mutation_request(
        client,
        route,
        csrf_token,
        origin="https://untrusted.example.test",
    )

    assert response.status_code == 403
    assert not mocked_integrations["post"]
    assert not mocked_integrations["cloudinary"]


@pytest.mark.parametrize("route", MUTATION_ROUTES)
@pytest.mark.parametrize("must_change_password", [True])
def test_mutations_remain_blocked_until_password_is_changed(
    product_client,
    mocked_integrations,
    route,
    must_change_password,
):
    client, _ = product_client
    csrf_token = login(client)

    response = mutation_request(client, route, csrf_token)

    assert response.status_code == 403
    assert response.json()["detail"].startswith("Password change required")
    assert not mocked_integrations["post"]
    assert not mocked_integrations["cloudinary"]


def test_mutation_routes_preserve_existing_external_payloads(
    product_client,
    mocked_integrations,
):
    client, _ = product_client
    csrf_token = login(client)

    status_response = mutation_request(
        client,
        "/api/products/update-status",
        csrf_token,
    )
    image_response = mutation_request(
        client,
        "/api/products/update-image",
        csrf_token,
    )
    upload_response = mutation_request(
        client,
        "/api/upload-image",
        csrf_token,
    )

    assert status_response.status_code == 200
    assert image_response.status_code == 200
    assert upload_response.status_code == 200
    assert mocked_integrations["post"][0][1]["json"] == {
        "product_id": "prod-1",
        "row_number": 2,
        "product_name": "Test Product",
        "decision": "approved",
        "admin_identity": "Product User",
        "admin_notes": "Reviewed",
    }
    assert mocked_integrations["post"][1][1]["json"] == {
        "row_number": 2,
        "image_url": "https://res.cloudinary.com/test/image/upload/example.jpg",
    }
    upload_args, upload_kwargs = mocked_integrations["cloudinary"][0]
    assert upload_args == (make_image_bytes("JPEG"),)
    assert mocked_integrations["cloudinary_positions"] == [0]
    assert mocked_integrations["cloudinary_closed_states"] == [False]
    timeout = upload_kwargs.pop("timeout")
    assert isinstance(timeout, Timeout)
    assert timeout.connect_timeout == 10
    assert timeout.read_timeout == 60
    assert upload_kwargs == {
        "folder": "8-market-days/products",
        "resource_type": "image",
    }


@pytest.mark.parametrize(
    ("case", "expected_status"),
    [
        ("empty", 400),
        ("small", 200),
        ("exact-limit", 200),
        ("one-byte-over", 413),
        ("larger-oversized", 413),
    ],
    ids=["empty", "small", "exact-limit", "one-byte-over", "larger-oversized"],
)
def test_image_upload_enforces_size_limit(
    product_client,
    mocked_integrations,
    case,
    expected_status,
):
    client, _ = product_client
    csrf_token = login(client)
    image_data = make_image_bytes("JPEG")
    if case == "empty":
        image_data = b""
    elif case == "exact-limit":
        image_data = jpeg_bytes_at_size(main.MAX_IMAGE_SIZE_BYTES)
    elif case == "one-byte-over":
        image_data = jpeg_bytes_at_size(main.MAX_IMAGE_SIZE_BYTES + 1)
    elif case == "larger-oversized":
        image_data = b"x" * (12 * 1024 * 1024)

    response = client.post(
        "/api/upload-image",
        headers={
            "origin": TRUSTED_ORIGIN,
            "X-CSRF-Token": csrf_token,
        },
        files={"file": ("product.jpg", image_data, "image/jpeg")},
    )

    assert response.status_code == expected_status
    if expected_status != 200:
        assert not mocked_integrations["cloudinary"]
    else:
        assert len(mocked_integrations["cloudinary"]) == 1


def test_image_upload_success_response_remains_compatible(
    product_client,
    mocked_integrations,
):
    client, _ = product_client
    csrf_token = login(client)

    response = client.post(
        "/api/upload-image",
        headers={
            "origin": TRUSTED_ORIGIN,
            "X-CSRF-Token": csrf_token,
        },
        files={
            "file": (
                "product.jpg",
                make_image_bytes("JPEG"),
                "image/jpeg",
            )
        },
    )

    assert response.status_code == 200
    assert response.json() == {
        "success": True,
        "message": "Product image uploaded successfully.",
        "image_url": "https://res.cloudinary.com/test/image/upload/example.jpg",
        "public_id": "products/example",
        "format": "jpg",
        "size": 12,
    }


def test_image_upload_closes_file_after_content_type_validation_error(
    product_client,
    mocked_integrations,
):
    upload = main.UploadFile(
        file=BytesIO(b"image"),
        filename="product.gif",
        headers=Headers({"content-type": "image/gif"}),
    )

    with pytest.raises(HTTPException) as error:
        asyncio.run(
            main.upload_product_image(
                file=upload,
                admin=None,
                trusted_origin=None,
                authorized_admin=None,
            )
        )

    assert error.value.status_code == 400
    assert upload.file.closed
    assert not mocked_integrations["cloudinary"]


def test_cloudinary_upload_runs_in_worker_thread(
    product_client,
    mocked_integrations,
    monkeypatch,
):
    client, _ = product_client
    csrf_token = login(client)
    endpoint_thread_ids = []
    original_run_in_threadpool = main.run_in_threadpool

    async def record_endpoint_thread(func, *args, **kwargs):
        endpoint_thread_ids.append(threading.get_ident())
        return await original_run_in_threadpool(func, *args, **kwargs)

    monkeypatch.setattr(main, "run_in_threadpool", record_endpoint_thread)

    response = client.post(
        "/api/upload-image",
        headers={
            "origin": TRUSTED_ORIGIN,
            "X-CSRF-Token": csrf_token,
        },
        files={
            "file": (
                "product.jpg",
                make_image_bytes("JPEG"),
                "image/jpeg",
            )
        },
    )

    assert response.status_code == 200
    assert endpoint_thread_ids
    assert mocked_integrations["cloudinary_thread_ids"]
    assert mocked_integrations["cloudinary_closed_states"] == [False]
    assert (
        mocked_integrations["cloudinary_thread_ids"][0]
        != endpoint_thread_ids[0]
    )


def raise_cloudinary_error_from(cause, message):
    try:
        raise cause
    except Exception as original_error:
        raise CloudinaryError(message) from original_error


@pytest.mark.parametrize(
    (
        "cause",
        "expected_status",
        "category",
        "wrap_cloudinary_error",
        "expected_exception_class",
    ),
    [
        (
            MaxRetryError(
                None,
                "/upload",
                ConnectTimeoutError(None, "connect timed out"),
            ),
            504,
            "timeout",
            True,
            "Error",
        ),
        (
            ReadTimeoutError(None, "/upload", "read timed out"),
            504,
            "timeout",
            True,
            "Error",
        ),
        (
            NewConnectionError(None, "connection refused"),
            502,
            "upstream_error",
            True,
            "Error",
        ),
        (
            AuthorizationRequired("simulated-cloud-secret"),
            502,
            "upstream_error",
            False,
            "AuthorizationRequired",
        ),
    ],
    ids=[
        "connect-timeout",
        "read-timeout",
        "connection-failure",
        "cloudinary-authentication-error",
    ],
)
def test_cloudinary_failures_are_classified_and_sanitized(
    product_client,
    mocked_integrations,
    monkeypatch,
    caplog,
    cause,
    expected_status,
    category,
    wrap_cloudinary_error,
    expected_exception_class,
):
    client, _ = product_client
    csrf_token = login(client)
    simulated_secret = "simulated-cloud-secret"

    def fail_upload(*args, **kwargs):
        if wrap_cloudinary_error:
            raise_cloudinary_error_from(
                cause,
                f"upstream details contain {simulated_secret}",
            )
        raise cause

    monkeypatch.setattr(main.cloudinary.uploader, "upload", fail_upload)
    caplog.set_level(logging.ERROR, logger="main")

    response = client.post(
        "/api/upload-image",
        headers={
            "origin": TRUSTED_ORIGIN,
            "X-CSRF-Token": csrf_token,
        },
        files={
            "file": (
                "product.jpg",
                make_image_bytes("JPEG"),
                "image/jpeg",
            )
        },
    )

    assert response.status_code == expected_status
    assert simulated_secret not in response.text
    assert simulated_secret not in caplog.text
    assert f"category={category}" in caplog.text
    assert f"exception_class={expected_exception_class}" in caplog.text


@pytest.mark.parametrize(
    "result",
    [
        None,
        [],
        {"secure_url": "https://res.cloudinary.com/test/image/upload/example.jpg"},
        {"secure_url": "", "public_id": "products/example"},
    ],
    ids=["none", "wrong-type", "missing-public-id", "empty-url"],
)
def test_incomplete_cloudinary_response_returns_controlled_error(
    product_client,
    mocked_integrations,
    monkeypatch,
    caplog,
    result,
):
    client, _ = product_client
    csrf_token = login(client)
    monkeypatch.setattr(
        main.cloudinary.uploader,
        "upload",
        lambda *args, **kwargs: result,
    )
    caplog.set_level(logging.ERROR, logger="main")

    response = client.post(
        "/api/upload-image",
        headers={
            "origin": TRUSTED_ORIGIN,
            "X-CSRF-Token": csrf_token,
        },
        files={
            "file": (
                "product.jpg",
                make_image_bytes("JPEG"),
                "image/jpeg",
            )
        },
    )

    assert response.status_code == 502
    assert response.json()["detail"] == "Image upload failed."
    assert "invalid_response" in caplog.text
    assert "InvalidCloudinaryResponse" in caplog.text


def test_image_file_is_closed_after_cloudinary_failure(
    product_client,
    mocked_integrations,
    monkeypatch,
):
    client, _ = product_client
    csrf_token = login(client)
    upload_files = []

    def fail_upload(upload_file, **kwargs):
        upload_files.append(upload_file)
        assert not upload_file.closed
        raise CloudinaryError("simulated upstream error")

    monkeypatch.setattr(main.cloudinary.uploader, "upload", fail_upload)

    response = client.post(
        "/api/upload-image",
        headers={
            "origin": TRUSTED_ORIGIN,
            "X-CSRF-Token": csrf_token,
        },
        files={
            "file": (
                "product.jpg",
                make_image_bytes("JPEG"),
                "image/jpeg",
            )
        },
    )

    assert response.status_code == 502
    assert len(upload_files) == 1
    assert upload_files[0].closed


@pytest.mark.parametrize(
    ("image_format", "content_type"),
    [
        ("JPEG", "image/jpeg"),
        ("PNG", "image/png"),
        ("WEBP", "image/webp"),
    ],
)
def test_image_upload_accepts_supported_image_formats(
    product_client,
    mocked_integrations,
    image_format,
    content_type,
):
    client, _ = product_client
    csrf_token = login(client)

    response = client.post(
        "/api/upload-image",
        headers={
            "origin": TRUSTED_ORIGIN,
            "X-CSRF-Token": csrf_token,
        },
        files={
            "file": (
                "product",
                make_image_bytes(image_format),
                content_type,
            )
        },
    )

    assert response.status_code == 200
    assert len(mocked_integrations["cloudinary"]) == 1
    assert mocked_integrations["cloudinary_positions"] == [0]


@pytest.mark.parametrize(
    ("image_data", "content_type"),
    [
        (make_image_bytes("PNG"), "image/jpeg"),
        (b"not an image", "image/jpeg"),
        (make_image_bytes("JPEG")[:-2], "image/jpeg"),
        (make_image_bytes("GIF"), "image/jpeg"),
        (png_with_dimensions(8000, 5001), "image/png"),
        (
            make_image_bytes("WEBP", save_all=True),
            "image/webp",
        ),
    ],
    ids=[
        "mime-signature-mismatch",
        "corrupt-image",
        "truncated-image",
        "unsupported-image-format",
        "pixel-limit",
        "animated-webp",
    ],
)
def test_image_upload_rejects_invalid_image_content(
    product_client,
    mocked_integrations,
    image_data,
    content_type,
):
    client, _ = product_client
    csrf_token = login(client)

    response = client.post(
        "/api/upload-image",
        headers={
            "origin": TRUSTED_ORIGIN,
            "X-CSRF-Token": csrf_token,
        },
        files={"file": ("product", image_data, content_type)},
    )

    assert response.status_code == 400
    assert not mocked_integrations["cloudinary"]


def test_product_json_models_reject_invalid_payloads(
    product_client,
    mocked_integrations,
):
    client, _ = product_client
    csrf_token = login(client)
    headers = {
        "origin": TRUSTED_ORIGIN,
        "X-CSRF-Token": csrf_token,
    }
    image_route = "/api/products/update-image"
    status_route = "/api/products/update-status"
    image_url = "https://res.cloudinary.com/test/image/upload/example.jpg"
    valid_status = {
        "product_id": "prod-1",
        "row_number": 2,
        "product_name": "Test Product",
        "decision": "approved",
        "admin_identity": "Product User",
        "admin_notes": "Reviewed",
    }
    invalid_requests = [
        (image_route, {"image_url": image_url}),
        (image_route, {"row_number": 2}),
        (image_route, {"row_number": 2, "image_url": ""}),
        (image_route, {"row_number": 1, "image_url": image_url}),
        (image_route, {"row_number": 0, "image_url": image_url}),
        (image_route, {"row_number": 2, "image_url": "i" * 2049}),
        (
            image_route,
            {"row_number": 2, "image_url": image_url, "unexpected": True},
        ),
        (
            status_route,
            {"row_number": 2, "decision": "approved"},
        ),
        (
            status_route,
            {"product_id": "prod-1", "decision": "approved"},
        ),
        (
            status_route,
            {"product_id": "prod-1", "row_number": 2},
        ),
        (
            status_route,
            {**valid_status, "product_id": ""},
        ),
        (
            status_route,
            {**valid_status, "product_id": "p" * 121},
        ),
        (
            status_route,
            {**valid_status, "row_number": 1},
        ),
        (
            status_route,
            {**valid_status, "decision": "pending"},
        ),
        (
            status_route,
            {**valid_status, "decision": ""},
        ),
        (
            status_route,
            {**valid_status, "product_name": "n" * 201},
        ),
        (
            status_route,
            {**valid_status, "admin_identity": "a" * 151},
        ),
        (
            status_route,
            {**valid_status, "admin_notes": "n" * 2001},
        ),
        (
            status_route,
            {**valid_status, "unexpected": True},
        ),
    ]

    for route, payload in invalid_requests:
        response = client.post(route, headers=headers, json=payload)
        assert response.status_code == 422, (route, payload)

    assert not mocked_integrations["post"]


def test_unsupported_role_fails_closed_on_product_routes(
    product_client,
    mocked_integrations,
):
    client, testing_session = product_client
    login(client)

    db = testing_session()
    try:
        admin = db.scalar(
            select(AdminUser).where(AdminUser.username == "product-user")
        )
        assert admin is not None
        admin.role = "Unsupported Role"
        db.commit()
    finally:
        db.close()

    response = client.get("/api/products")

    assert response.status_code == 401
    assert not mocked_integrations["get"]
