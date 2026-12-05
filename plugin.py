from typing import Any, Dict, List, Optional

from fastapi import APIRouter

from app.core.i18n import N_
from app.core.plugin_contracts import STOREFRONT_LOGIN_HOOK, STOREFRONT_PROFILE_HOOK
from app.core.plugins import BasePlugin
from app.plugins.google_login.jobs import STALE_SIGNUPS_PURGE_JOB
from app.plugins.google_login.lifecycle import forget_account, release_to_staff
from app.plugins.google_login.config import AUTO_CREATE_KEY, CLIENT_ID_KEY, CLIENT_SECRET_KEY, CONFIRM_EMAIL_KEY
from app.plugins.google_login.models import GoogleLoginIdentityORM, GoogleLoginPendingProfileORM
from app.plugins.google_login.router import router as google_login_router

STOREFRONT_SCRIPT = "google_login/templates/storefront.jinja2"
LOGIN_HOOK_TEMPLATE = "google_login/templates/login_hook.jinja2"
PROFILE_HOOK_TEMPLATE = "google_login/templates/profile_hook.jinja2"


class GoogleLoginPlugin(BasePlugin):
    """"Continue with Google" for storefront customers (OpenID Connect, authorization code flow)."""

    id = "google_login"
    name = "Google Login"
    version = "1.0.0"
    description = "Lets customers sign in or sign up with their Google account."
    author = "ZenShop Team"

    def get_models(self) -> List[Any]:
        return [GoogleLoginIdentityORM, GoogleLoginPendingProfileORM]

    def get_api_router(self) -> Optional[APIRouter]:
        """Endpoints under /api/v1/plugins/google_login (login flow and account link)."""
        return google_login_router

    def on_user_create(self, user: Any, session: Any) -> None:
        """Nothing to do: accounts created elsewhere have no Google link."""

    def on_user_update(self, user: Any, session: Any) -> None:
        release_to_staff(user, session)

    def on_user_delete(self, user_id: int, session: Any) -> None:
        forget_account(user_id, session)

    def get_background_jobs(self) -> List[Any]:
        """Daily removal of the sign-ups never completed."""
        return [STALE_SIGNUPS_PURGE_JOB]

    def get_storefront_scripts(self) -> List[str]:
        return [STOREFRONT_SCRIPT]

    def get_storefront_hooks(self) -> Dict[str, List[str]]:
        return {"storefront_scripts": [STOREFRONT_SCRIPT], STOREFRONT_LOGIN_HOOK: [LOGIN_HOOK_TEMPLATE],
                STOREFRONT_PROFILE_HOOK: [PROFILE_HOOK_TEMPLATE]}

    def get_extra_settings_schema(self) -> List[Dict[str, Any]]:
        return [
            {
                "key": CLIENT_ID_KEY,
                "label": N_("Google Client ID"),
                "type": "text",
                "default": "",
                "description": N_("Client ID of an OAuth client of type Web application (console.cloud.google.com)."),
            },
            {
                "key": CLIENT_SECRET_KEY,
                "label": N_("Google Client Secret"),
                "type": "text",
                "default": "",
                "description": N_(
                    "Client secret of the same OAuth client. Stored encrypted. Add "
                    "/api/v1/plugins/google_login/callback on your public store address to its authorized redirect URIs."
                ),
            },
            {
                "key": AUTO_CREATE_KEY,
                "label": N_("Create accounts automatically"),
                "type": "boolean",
                "default": True,
                "description": N_(
                    "Create a customer account when someone signs in with Google for the first time. "
                    "Existing accounts are always linked only after their password is confirmed."
                ),
            },
            {
                "key": CONFIRM_EMAIL_KEY,
                "label": N_("Confirm the email of new sign-ups"),
                "type": "boolean",
                "default": True,
                "description": N_(
                    "New customers who sign up with Google must also open the store's confirmation link before "
                    "ordering. Switch off to trust the address Google reports."
                ),
            },
        ]

    def get_custom_layout_widgets(self) -> List[Dict[str, Any]]:
        return [
            {
                "type": "plugin_widget",
                "plugin_id": "google_login",
                "widget_id": "google_login_button",
                "title": N_("Continue with Google button"),
                "description": N_("Sign-in button for Google Login"),
                "icon": "ti ti-brand-google",
                "grapesjs_block": {
                    "id": "zenshop-plugin-google-login",
                    "label": N_("Google Login"),
                    "category": "ZenShop Widgets",
                    "content": """
                        <div class="w-full my-4">
                            <a data-zenshop-google-login href="/api/v1/plugins/google_login/start" class="w-full py-3 bg-white text-[#1f1f1f] border border-[#747775] font-bold text-sm hover:bg-[#f2f2f2] flex items-center justify-center gap-2 rounded-md transition-colors">
                                <i class="ti ti-brand-google text-xl"></i>
                                <span>Continue with Google</span>
                            </a>
                        </div>
                    """,
                    "attributes": {"class": "gjs-block-custom"},
                },
            }
        ]
