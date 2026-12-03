from allauth.account.adapter import DefaultAccountAdapter
from allauth.core.exceptions import ImmediateHttpResponse
from allauth.socialaccount.adapter import DefaultSocialAccountAdapter
from django.conf import settings
from django.http import HttpResponseForbidden


ALLOWED_EMAIL_DOMAIN = "@ua.edu.ph"


def has_verified_university_email(sociallogin):
    email = (sociallogin.user.email or "").strip().casefold()
    if not email.endswith(ALLOWED_EMAIL_DOMAIN):
        return False

    return any(
        address.email.strip().casefold() == email and address.verified
        for address in sociallogin.email_addresses
    )


class UniversityAccountAdapter(DefaultAccountAdapter):
    def is_open_for_signup(self, request):
        return False


class UniversitySocialAccountAdapter(DefaultSocialAccountAdapter):
    def list_apps(self, request, provider=None, client_id=None):
        apps = super().list_apps(request, provider, client_id)
        if (
            settings.GOOGLE_OAUTH_CLIENT_ID
            and settings.GOOGLE_OAUTH_CLIENT_SECRET
            and provider in (None, "google")
        ):
            return [
                app
                for app in apps
                if app.provider != "google" or app.pk is None
            ]
        return apps

    def is_open_for_signup(self, request, sociallogin):
        return has_verified_university_email(sociallogin)

    def pre_social_login(self, request, sociallogin):
        if not has_verified_university_email(sociallogin):
            response = HttpResponseForbidden(
                "Sign in with a verified Google account ending in @ua.edu.ph."
            )
            raise ImmediateHttpResponse(response)
