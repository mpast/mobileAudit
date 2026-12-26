from django.conf import settings


def registration(request):
    """Let every page know whether to offer the sign-up links."""
    return {'registration_enabled': settings.REGISTRATION_ENABLED}
