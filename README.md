# ZenShop Google Login plugin

"Continue with Google" for the customers of [ZenShop](https://github.com/DigitalMori/ZenShop) (OpenID Connect, server-side authorization code flow with PKCE).

## Features

- Sign-in and sign-up button on the `/login` page, next to the header login link and as a page builder block.
- The same account completion rules as the storefront registration: a new account stays inactive until the required data is entered.
- Existing accounts are linked only after their password (and second factor, when enabled) is confirmed.
- Customers can unlink Google from their account page.
- English and Italian texts.

## Install

1. Copy this repository to `app/plugins/google_login` of a ZenShop checkout (a copy, not a symlink: the core refuses plugin folders outside `app/plugins`).
2. Enable the plugin from the **Plugins** page. Its database tables are created by the core.
3. Fill in its settings. The button appears once the Client ID and the Client Secret are set.

## Google Cloud setup

1. In the [Google Cloud console](https://console.cloud.google.com/) create or choose a project.
2. Configure the **OAuth consent screen** (Google Auth Platform): app name, support email, your domain, privacy policy. The plugin asks only for the `openid`, `email` and `profile` scopes.
3. Create an **OAuth client ID** of type **Web application**.
4. Add to **Authorized redirect URIs** your public store address followed by:

   ```
   /api/v1/plugins/google_login/callback
   ```

5. Copy the Client ID and the Client Secret into the plugin settings.
6. Publish the app: while it is in testing, only the test users listed in the console can sign in.

The redirect URI is built from the core setting `PUBLIC_BASE_URL`, which must match the registered one exactly (scheme, host, port).

## Settings

| Setting | Default | Meaning |
|---|---|---|
| Google Client ID | empty | ID of the OAuth client. |
| Google Client Secret | empty | Stored encrypted. |
| Create accounts automatically | on | Create a customer account on the first Google sign-in. |
| Confirm the email of new sign-ups | on | New customers must also open the store's confirmation link before ordering. Switch off to trust the address Google reports. |

## Account rules

| Situation | Result |
|---|---|
| Google account already linked | Signs in to the linked account (second factor and forced password change still apply). |
| Password or email of the account changed since linking | The password must be confirmed again. |
| Email belongs to an existing customer | Linked only after the customer enters its password; the owner is warned by email. |
| Unknown email | A customer account is created, if automatic creation is on. |
| New account | Stays inactive until the required data is provided: first name, last name, fiscal code and its country. Phone and password are optional. |
| Email not shared | The customer is asked to grant it. |
| Email not verified by Google | Refused. |
| Staff or disabled account | Refused. |

Sign-ups never completed are deleted daily once older than the core setting `UNVERIFIED_ACCOUNT_RETENTION_DAYS`. If the staff changes an account still waiting for its data, the pending sign-up is cancelled and Google can no longer activate it.

## Endpoints

All under `/api/v1/plugins/google_login`.

| Method and path | Purpose |
|---|---|
| `GET /config` | Whether the button must be shown. |
| `GET /start` | Redirects to Google. |
| `GET /callback` | Redirect URI registered in Google Cloud. |
| `GET /link-page`, `POST /link` | Password confirmation of an existing account. |
| `POST /two-factor` | Second factor. |
| `GET /profile`, `POST /profile` | Completion of a new account. |
| `GET /account`, `DELETE /account` | The signed-in customer's Google link. |

## Security and privacy

- The OAuth round trip is protected by a single-use `state`, PKCE and an OpenID Connect `nonce`, kept in encrypted HttpOnly cookies.
- The ID token is read directly from Google's token endpoint over TLS; issuer, audience, expiry, nonce and subject are validated.
- No Google access or refresh token is stored: only the Google account identifier, linked to the store account.
- Return addresses are limited to storefront pages of the same site.
- Login round trips, password and code attempts are rate limited; the store CAPTCHA is honoured.
- Unlinking or deleting the account removes the link.

## Tests

The tests in `tests/` use ZenShop's fixtures: install the plugin as above, then run from the ZenShop folder:

```bash
ENVIRONMENT=development python -m pytest -p tests.conftest <path to this repository>/tests
```

## Release

Every push to `main` runs [the release workflow](.github/workflows/release.yml): when the `version` in `plugin.py` has no tag yet, it runs the tests against the ZenShop core and creates the tag `vX.Y.Z` with its GitHub release. Then import the tag from the ZenShop Workshop dashboard. To release again, bump `version`.

The repository needs the secret `ZENSHOP_CORE_TOKEN`: a fine-grained token with read-only access (Contents) to `DigitalMori/ZenShop`.

## License

GNU Affero General Public License v3.0 (see [LICENSE](LICENSE)), the same as ZenShop.
