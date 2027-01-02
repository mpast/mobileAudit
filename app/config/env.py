import os

TRUE_VALUES = ('true', '1', 'yes', 'on')
FALSE_VALUES = ('false', '0', 'no', 'off')


def env_bool(key, default):
    """Read an on/off environment variable, rejecting anything ambiguous.

    getenv.env() returns unrecognised text such as "false" as a non-empty (truthy)
    string, which would silently leave a setting on.
    """
    value = os.environ.get(key)
    if value is None:
        return default

    normalized = value.strip().strip('\'"').lower()
    if normalized in TRUE_VALUES:
        return True
    if normalized in FALSE_VALUES:
        return False
    raise ValueError('{} must be True or False, got {!r}'.format(key, value))
