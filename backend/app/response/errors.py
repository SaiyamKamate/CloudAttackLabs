"""The response engine's refusals use the API's error format (errors.ApiError)."""
from __future__ import annotations

from ..errors import ApiError


class ResponseRefused(ApiError):
    """A response step was refused before anything was changed on a target."""
