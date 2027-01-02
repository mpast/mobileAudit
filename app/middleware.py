from django.conf import settings
from django.contrib.auth.middleware import LoginRequiredMiddleware


class GuestAccessMiddleware(LoginRequiredMiddleware):
    """Send logged-out visitors to the login page when guest access is off.

    REST framework views are exempt from LoginRequiredMiddleware because they
    authenticate with tokens; app.api.GuestAccessAllowed covers them.
    """

    def process_view(self, request, view_func, view_args, view_kwargs):
        if settings.GUEST_ENABLED:
            return None
        return super().process_view(request, view_func, view_args, view_kwargs)
