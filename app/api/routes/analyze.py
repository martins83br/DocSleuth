from __future__ import annotations

from typing import Annotated

from fastapi import (
    APIRouter,
    File,
    HTTPException,
    UploadFile,
)

from app.core.config import settings
from app.core.security import (
    detect_document_type,
    sanitize_filename,
    validate_extension,
)
from app.services.analyzer import (
    analyze_document,
)

router = APIRouter(
    prefix="/api",
    tags=["analysis"],
)


@router.post("/analyze")
async def analyze(
    file: Annotated[
        UploadFile,
        File(...),
    ],
) -> dict:
    original_name = (
        file.filename
        or "document"
    )

    try:
        validate_extension(
            original_name
        )

    except ValueError as exc:
        raise HTTPException(
            status_code=415,
            detail=str(exc),
        ) from exc

    try:
        data = await file.read(
            settings.max_upload_bytes + 1
        )

        if not data:
            raise HTTPException(
                status_code=400,
                detail=(
                    "The uploaded document "
                    "is empty."
                ),
            )

        if (
            len(data)
            > settings.max_upload_bytes
        ):
            raise HTTPException(
                status_code=413,
                detail=(
                    "Document exceeds the "
                    f"{settings.max_upload_mb} "
                    "MB limit."
                ),
            )

        detected_type = (
            detect_document_type(data)
        )

        if detected_type != "pdf":
            raise HTTPException(
                status_code=415,
                detail=(
                    "The file content does "
                    "not match a supported "
                    "PDF "
                    "document."
                ),
            )

        safe_name = sanitize_filename(
            original_name
        )

        return analyze_document(
            filename=safe_name,
            data=data,
        )

    except HTTPException:
        raise

    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
    ) as exc:
        raise HTTPException(
            status_code=422,
            detail=(
                "The document could not "
                "be analyzed safely."
            ),
        ) from exc

    finally:
        await file.close()
