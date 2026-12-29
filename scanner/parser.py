"""Extract URLs, forms, comments, script paths, and JSON IDs."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterable
from urllib.parse import urljoin

from bs4 import BeautifulSoup, Comment

from .fetcher import FetchResult


_PATH_PATTERN = re.compile(r"(?<![:/])/(?!/)[^\s\"'<>`\\]+")
_ABSOLUTE_URL_PATTERN = re.compile(r"https?://[^\s\"'<>`\\]+", re.IGNORECASE)
_PROTOCOL_RELATIVE_PATTERN = re.compile(r"(?<!:)//[^\s\"'<>`\\]+")
_ID_TEMPLATE_PATTERN = re.compile(r"\{id\}", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class FormField:
    name: str
    field_type: str
    value: str
    required: bool
    hidden: bool


@dataclass(frozen=True, slots=True)
class Form:
    action: str
    method: str
    fields: tuple[FormField, ...]


@dataclass(frozen=True, slots=True)
class ParsedResponse:
    kind: str
    content_type: str
    title: str
    urls: tuple[str, ...]
    forms: tuple[Form, ...]
    ids: tuple[str, ...]


def _deduplicate(values: Iterable[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(value for value in values if value))


def _clean_path(value: str) -> str:
    value = value.strip().replace("\\/", "/")
    value = value.rstrip(".,;")
    while value.endswith(")") and value.count(")") > value.count("("):
        value = value[:-1].rstrip(".,;")
    while value.endswith("]") and value.count("]") > value.count("["):
        value = value[:-1].rstrip(".,;")
    return value


def _extract_paths(text: str, base_url: str) -> list[str]:
    text = text.replace("\\/", "/")
    protected = list(text)
    urls: list[str] = []

    for pattern in (_ABSOLUTE_URL_PATTERN, _PROTOCOL_RELATIVE_PATTERN):
        for match in pattern.finditer(text):
            value = _clean_path(match.group(0))
            if value:
                urls.append(urljoin(base_url, value))
            for index in range(match.start(), match.end()):
                protected[index] = " "

    masked = "".join(protected)
    for match in _PATH_PATTERN.finditer(masked):
        value = _clean_path(match.group(0))
        if value:
            urls.append(urljoin(base_url, value))
    return urls


def _parse_form(form_tag: Any, base_url: str) -> Form:
    fields: list[FormField] = []
    for tag in form_tag.find_all(["input", "select", "textarea"]):
        name = tag.get("name")
        if not name:
            continue

        if tag.name == "select":
            selected = tag.find("option", selected=True)
            if selected is None:
                selected = tag.find("option")
            value = ""
            if selected is not None:
                value = selected.get("value", selected.get_text(strip=True))
        elif tag.name == "textarea":
            value = tag.get_text()
        else:
            value = tag.get("value", "")

        field_type = tag.get("type", "text" if tag.name != "select" else "select")
        fields.append(
            FormField(
                name=str(name),
                field_type=str(field_type).lower(),
                value=str(value),
                required=tag.has_attr("required"),
                hidden=str(field_type).lower() == "hidden",
            )
        )

    action = form_tag.get("action") or base_url
    return Form(
        action=urljoin(base_url, str(action)),
        method=str(form_tag.get("method", "GET")).upper(),
        fields=tuple(fields),
    )


def parse_html(content: str, base_url: str) -> ParsedResponse:
    soup = BeautifulSoup(content, "html.parser")
    base_tag = soup.find("base", href=True)
    effective_base = urljoin(base_url, str(base_tag["href"])) if base_tag else base_url
    title = soup.title.get_text(" ", strip=True) if soup.title else ""

    urls: list[str] = []
    for tag in soup.find_all("a", href=True):
        urls.append(urljoin(effective_base, str(tag["href"])))

    forms = tuple(_parse_form(tag, effective_base) for tag in soup.find_all("form"))
    urls.extend(form.action for form in forms)

    for tag in soup.find_all("script"):
        script_content = tag.string if tag.string is not None else tag.get_text()
        urls.extend(_extract_paths(str(script_content), effective_base))

    for comment in soup.find_all(string=lambda value: isinstance(value, Comment)):
        urls.extend(_extract_paths(str(comment), effective_base))

    return ParsedResponse(
        kind="html",
        content_type="text/html",
        title=title,
        urls=_deduplicate(urls),
        forms=forms,
        ids=(),
    )


def _is_id_key(key: str) -> bool:
    lowered = key.lower()
    return (
        lowered in {"id", "_id", "uuid", "guid"}
        or lowered.endswith("_id")
        or lowered.endswith("uuid")
    )


def _collect_json_values(value: Any, paths: list[str], ids: list[str]) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            key_text = str(key)
            if _is_id_key(key_text) and isinstance(child, (str, int, float)) and not isinstance(child, bool):
                ids.append(str(child))
            _collect_json_values(child, paths, ids)
    elif isinstance(value, list):
        for child in value:
            _collect_json_values(child, paths, ids)
    elif isinstance(value, str) and value.startswith("/"):
        paths.append(value)


def parse_json(content: str, base_url: str) -> ParsedResponse:
    try:
        payload = json.loads(content)
    except (json.JSONDecodeError, TypeError):
        return ParsedResponse("json", "application/json", "", (), (), ())

    raw_paths: list[str] = []
    ids: list[str] = []
    _collect_json_values(payload, raw_paths, ids)
    unique_ids = _deduplicate(ids)

    urls: list[str] = []
    for path in raw_paths:
        if _ID_TEMPLATE_PATTERN.search(path):
            if not unique_ids:
                continue
            for identifier in unique_ids:
                expanded = _ID_TEMPLATE_PATTERN.sub(lambda _: identifier, path)
                urls.append(urljoin(base_url, expanded))
        else:
            urls.append(urljoin(base_url, path))

    return ParsedResponse(
        kind="json",
        content_type="application/json",
        title="",
        urls=_deduplicate(urls),
        forms=(),
        ids=unique_ids,
    )


def parse_response(response: FetchResult) -> ParsedResponse:
    stripped = response.text.lstrip()
    looks_like_json = stripped.startswith(("{", "["))
    looks_like_html = stripped[:512].lower().startswith(("<!doctype", "<html"))

    if "json" in response.content_type or (not response.content_type and looks_like_json):
        return parse_json(response.text, response.url)
    if "html" in response.content_type or (not response.content_type and looks_like_html):
        return parse_html(response.text, response.url)
    return ParsedResponse(
        kind="other",
        content_type=response.content_type,
        title="",
        urls=(),
        forms=(),
        ids=(),
    )
