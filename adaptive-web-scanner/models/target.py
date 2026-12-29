"""Cấu trúc dữ liệu cho Endpoint, Form và Parameter."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import urlsplit

ParamLocation = Literal["query", "body", "path"]

_DIGITS = re.compile(r"/\d+(?=/|$)")


def pattern_key(method: str, url: str) -> str:
    """Khoá chuẩn hoá để lọc trùng: số trong path thay bằng {id}, bỏ query value."""
    parts = urlsplit(url)
    path = _DIGITS.sub("/{id}", parts.path or "/")
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    names = sorted(
        part.split("=", 1)[0] for part in parts.query.split("&") if part.strip()
    )
    query = "&".join(names)
    return f"{method.upper()} {path}" + (f"?{query}" if query else "")


@dataclass(slots=True)
class FormField:
    name: str
    field_type: str = "text"
    value: str = ""
    hidden: bool = False
    required: bool = False


@dataclass(slots=True)
class Form:
    action: str
    method: str = "GET"
    fields: list[FormField] = field(default_factory=list)

    def base_data(self, overrides: dict[str, str] | None = None) -> dict[str, str]:
        """Giá trị mặc định để submit form: giữ hidden, điền ô hiển thị."""
        data: dict[str, str] = {}
        for item in self.fields:
            if item.hidden:
                data[item.name] = item.value
            elif item.field_type in {"number", "range"}:
                data[item.name] = "1"
            elif item.field_type == "email":
                data[item.name] = "test@example.org"
            else:
                data[item.name] = "test"
        data.update(overrides or {})
        return data

    def text_fields(self) -> list[FormField]:
        skip = {"submit", "button", "reset", "checkbox", "radio", "file", "image"}
        return [f for f in self.fields if not f.hidden and f.field_type not in skip]


@dataclass(slots=True)
class Parameter:
    name: str
    location: ParamLocation = "query"


@dataclass(slots=True)
class Endpoint:
    url: str
    method: str = "GET"
    source: str = "link"
    depth: int = 0
    status: int = 200
    content_type: str = ""
    title: str = ""
    params: list[Parameter] = field(default_factory=list)
    form: Form | None = None
    ids: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return pattern_key(self.method, self.url)

    def probe_params(self) -> list[Parameter]:
        """Tham số có thể chèn payload."""
        if self.form is not None:
            body = [Parameter(f.name, "body") for f in self.form.text_fields()]
            if body:
                return body
        if self.params:
            return self.params
        return []

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "method": self.method,
            "source": self.source,
            "depth": self.depth,
            "status": self.status,
            "content_type": self.content_type,
            "title": self.title,
            "params": [{"name": p.name, "in": p.location} for p in self.params],
            "form_fields": [f.name for f in self.form.fields] if self.form else [],
        }
