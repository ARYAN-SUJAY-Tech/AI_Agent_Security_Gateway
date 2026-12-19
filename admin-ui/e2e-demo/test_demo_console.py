"""Browser test of built-in sign-in, against the one-command demo.

ASG_IMAGE=<image> docker compose -f compose.demo.yaml run --rm demo
pytest admin-ui/e2e-demo --browser chromium
"""

from __future__ import annotations

import os
import re
import uuid

import pytest
from playwright.sync_api import Browser, Page, expect

BASE = f"http://localhost:{os.environ.get('ASG_DEMO_PORT', '8090')}"


@pytest.fixture
def page(browser: Browser) -> Page:
    context = browser.new_context(base_url=BASE)
    page = context.new_page()
    violations: list[str] = []
    page.on(
        "console",
        lambda m: violations.append(m.text) if "Content Security Policy" in m.text else None,
    )
    yield page
    context.close()
    assert violations == []


def sign_in(page: Page, email: str, password: str) -> None:
    page.goto("/admin/")
    page.get_by_label("Email").fill(email)
    page.get_by_label("Password").fill(password)
    page.get_by_role("button", name="Sign in").click()


def test_wrong_password_is_refused(page: Page) -> None:
    sign_in(page, f"nobody-{uuid.uuid4().hex[:8]}@example.com", "not-the-password")
    expect(page.get_by_role("alert")).to_contain_text("Wrong email or password")


def test_owner_issues_a_credential_and_gets_connection_code(page: Page) -> None:
    sign_in(page, "demo@example.com", "demo-gateway")
    expect(page.get_by_test_id("role")).to_have_text("owner")
    page.get_by_role("link", name="Agents", exact=True).click()
    page.get_by_role("link", name="billing-assistant").click()
    page.get_by_role("button", name=re.compile("Issue credential", re.I)).click()
    snippet = page.get_by_test_id("snippet")
    expect(snippet).to_contain_text(f"{BASE}/mcp/")
    expect(snippet).to_contain_text("asg_live_")
    page.get_by_role("button", name="Claude Code").click()
    expect(snippet).to_contain_text("claude mcp add --transport http")


def test_invited_member_must_replace_the_temporary_password(page: Page, browser: Browser) -> None:
    email = f"auditor-{uuid.uuid4().hex[:8]}@example.com"
    sign_in(page, "demo@example.com", "demo-gateway")
    page.get_by_role("link", name="Team", exact=True).click()
    page.get_by_label("Email").fill(email)
    page.get_by_label("Role").first.select_option("auditor")
    page.get_by_label("Reason").first.fill("Reads the audit trail")
    page.get_by_role("button", name=re.compile("Invite", re.I)).click()
    temporary = page.get_by_label("Temporary password").input_value()

    context = browser.new_context(base_url=BASE)
    member = context.new_page()
    sign_in(member, email, temporary)
    member.get_by_label("New password", exact=True).fill("my own long password")
    member.get_by_label("Repeat new password").fill("my own long password")
    member.get_by_role("button", name="Save and sign in").click()
    expect(member.get_by_test_id("role")).to_have_text("auditor")
    context.close()


def test_audit_explains_the_blocked_call_in_plain_language(page: Page) -> None:
    sign_in(page, "demo@example.com", "demo-gateway")
    page.get_by_role("link", name="Audit", exact=True).click()
    row = page.get_by_role("row").filter(has_text="RESOURCE_SCOPE_MISMATCH").first
    expect(row).to_contain_text("Blocked: this agent's grant does not cover this item")
    expect(row).to_contain_text("denied")
