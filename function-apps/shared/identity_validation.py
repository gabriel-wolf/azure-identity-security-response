"""Validate resolved Identity and Entra identities before account operations."""
import logging

from shared.telemetry import log_event


def canonical_username(resolved, original_input=None):
    username = resolved.get("username") if isinstance(resolved, dict) else None
    if (not isinstance(username, str) or not username or len(username) > 256
            or any(character.isspace() or character in "/\\" for character in username)):
        log_event(logging.WARNING, "identity_validation", originalInput=original_input,
                  resolvedIdentityUsername=None, resolvedEntraUsername=None,
                  identityValidationResult="unresolved_or_ambiguous")
        raise ValueError("Identity response missing a single canonical username")
    return username


def identity_matches(username, user):
    entra_username = user.get("onPremisesSamAccountName") if isinstance(user, dict) else None
    return (isinstance(entra_username, str) and bool(entra_username)
            and username.casefold() == entra_username.casefold())


def validate_identity(original_input, resolved_username, user):
    valid = identity_matches(resolved_username, user)
    entra_username = user.get("onPremisesSamAccountName") if isinstance(user, dict) else None
    log_event(
        logging.INFO if valid else logging.WARNING, "identity_validation",
        originalInput=original_input, resolvedIdentityUsername=resolved_username,
        resolvedEntraUsername=entra_username if isinstance(entra_username, str) else None,
        identityValidationResult="validated" if valid else "rejected",
    )
    if not valid:
        raise ValueError("The username in Entra did not match the username in Identity.")
